package authmate

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neofs-s3-gw/api/cache"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	"github.com/nspcc-dev/neofs-s3-gw/creds/tokens"
	"github.com/nspcc-dev/neofs-s3-gw/internal/neofs/contracts"
	cid "github.com/nspcc-dev/neofs-sdk-go/container/id"
	"github.com/nspcc-dev/neofs-sdk-go/eacl"
	"github.com/nspcc-dev/neofs-sdk-go/netmap"
	session2 "github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/nspcc-dev/neofs-sdk-go/user"
	"go.uber.org/zap"
)

// PrmContainerCreate groups legacy auth-container creation parameters.
//
// Deprecated: contract-backed access-box issuance does not create containers.
// It remains for source compatibility with applications that construct it.
type PrmContainerCreate struct {
	// NeoFS identifier of the container creator.
	Owner user.ID

	// Container placement policy.
	Policy netmap.PlacementPolicy

	// Friendly name for the container (optional).
	FriendlyName string
}

// NetworkState represents NeoFS network state which is needed for authmate processing.
type NetworkState struct {
	// Current NeoFS time.
	Epoch uint64
	// Duration of the Morph chain block in ms.
	BlockDuration int64
	// Duration of the NeoFS epoch in Morph chain blocks.
	EpochDuration uint64
}

// NeoFS represents virtual connection to NeoFS network.
type NeoFS interface {
	// NeoFS interface required by credential tool.
	tokens.NeoFS

	// SetContainerEACL updates container EACL.
	SetContainerEACL(ctx context.Context, table eacl.Table, sessionTokenV2 *session2.Token) error

	// ContainerEACL gets container EACL.
	ContainerEACL(ctx context.Context, containerID cid.ID) (*eacl.Table, error)
}

// Agent contains client communicating with NeoFS and logger.
type Agent struct {
	neoFS NeoFS
	log   *zap.Logger
}

// New creates an object of type Agent that consists of Client and logger.
func New(log *zap.Logger, neoFS NeoFS) *Agent {
	return &Agent{log: log, neoFS: neoFS}
}

type (
	// ContainerPolicies contains mapping of aws LocationConstraint to neofs PlacementPolicy.
	ContainerPolicies map[string]string

	// IssueSecretOptions contains options for passing to Agent.IssueSecret method.
	IssueSecretOptions struct {
		// Container is unsupported for contract-backed issuance.
		//
		// Deprecated: access boxes are stored in the Access Box contract.
		Container             ContainerOptions
		NeoFSKey              *keys.PrivateKey
		GatesPublicKeys       []*keys.PublicKey
		SessionTokenRules     []byte
		SkipSessionRules      bool
		Lifetime              time.Duration
		AwsCliCredentialsFile string
		// Namespace is the S3 Gateway namespace stored in the contract entry.
		Namespace string
		// RPCHTTPEndpoints are used to submit the Access Box contract transaction.
		RPCHTTPEndpoints []string
		// ContainerPolicies are unsupported for contract-backed issuance.
		//
		// Deprecated: contract-backed S3 entries do not store placement policies.
		ContainerPolicies ContainerPolicies
	}

	// ContainerOptions groups parameters of an auth container.
	//
	// Deprecated: contract-backed access-box issuance does not use containers.
	ContainerOptions struct {
		ID              cid.ID
		FriendlyName    string
		PlacementPolicy string
	}

	// ObtainSecretOptions contains options for passing to Agent.ObtainSecret method.
	ObtainSecretOptions struct {
		// SecretAddress is an S3 access-key ID: either a legacy CID0OID value
		// or a raw Base58 Access Box contract ID.
		SecretAddress    string
		GatePrivateKey   *keys.PrivateKey
		RPCHTTPEndpoints []string
	}
)

// lifetimeOptions holds token lifetime, IssuedAt -- time the token was issued at, ExpireAt -- time when the token expires.
type lifetimeOptions struct {
	IssuedAt time.Time
	ExpireAt time.Time
}

type (
	issuingResult struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		WalletPublicKey string `json:"wallet_public_key"`
	}

	// ObtainingResult contains payload for obtainingSecret command.
	ObtainingResult struct {
		SessionTokenV2  *session2.Token `json:"-"`
		SecretAccessKey string          `json:"secret_access_key"`
	}
)

func checkPolicy(policyString string) (*netmap.PlacementPolicy, error) {
	var result netmap.PlacementPolicy

	err := result.DecodeString(policyString)
	if err == nil {
		return &result, nil
	}

	if err = result.UnmarshalJSON([]byte(policyString)); err == nil {
		return &result, nil
	}

	return nil, errors.New("can't parse placement policy")
}

// ParseContainerPolicies converts a LocationConstraint into the access box representation.
func ParseContainerPolicies(policy ContainerPolicies) ([]*accessbox.AccessBox_ContainerPolicy, error) {
	if policy == nil {
		return nil, nil
	}

	var result []*accessbox.AccessBox_ContainerPolicy
	for locationConstraint, placementPolicy := range policy {
		parsedPolicy, err := checkPolicy(placementPolicy)
		if err != nil {
			return nil, fmt.Errorf("check placement policy: %w", err)
		}

		result = append(result, &accessbox.AccessBox_ContainerPolicy{
			LocationConstraint: locationConstraint,
			Policy:             parsedPolicy.Marshal(),
		})
	}

	return result, nil
}

// IssueSecret creates an auth token, stores it in the Access Box contract and
// writes a new secret access key to w.
func (a *Agent) IssueSecret(ctx context.Context, w io.Writer, options *IssueSecretOptions) error {
	if err := validateIssueSecretOptions(options); err != nil {
		return err
	}

	var (
		// Backdate the session token timestamps for clock skew and leave the
		// same margin before the contract's one-year expiration limit.
		// https://github.com/nspcc-dev/neofs-node/pull/3671#discussion_r2709969518
		issuedAt = time.Now().Add(-accessBoxClockSkew)

		lifetime = lifetimeOptions{
			IssuedAt: issuedAt,
			ExpireAt: issuedAt.Add(options.Lifetime),
		}
	)

	var (
		secret          = NewSecret()
		secretAccessKey = hex.EncodeToString(secret)
	)

	gatesData, err := createTokens(options, lifetime, secret)
	if err != nil {
		return fmt.Errorf("create tokens: %w", err)
	}

	entries, err := buildContractEntries(options.Namespace, gatesData, options.GatesPublicKeys)
	if err != nil {
		return fmt.Errorf("prepare contract access box entries: %w", err)
	}

	contract, runner, waiter, contractHash, closeContract, err := openAccessBoxContract(ctx, a.log, options.RPCHTTPEndpoints, options.NeoFSKey)
	if err != nil {
		return fmt.Errorf("open access box contract: %w", err)
	}
	defer closeContract()

	id, err := putContractAccessBox(ctx, contract, runner, waiter, contractHash, options.NeoFSKey.PublicKey().GetScriptHash(), lifetime.ExpireAt.UnixMilli(), entries)
	if err != nil {
		if len(id) != 0 {
			accessKeyID, encodeErr := accessbox.EncodeContractAccessKeyID(id)
			if encodeErr != nil {
				return fmt.Errorf("encode created access box ID: %w", encodeErr)
			}
			return fmt.Errorf("access box %s issuance did not complete; it may be incomplete: %w", accessKeyID, err)
		}
		return fmt.Errorf("store access box in contract: %w", err)
	}

	accessKeyID, err := accessbox.EncodeContractAccessKeyID(id)
	if err != nil {
		return fmt.Errorf("encode created access box ID: %w", err)
	}

	ir := &issuingResult{
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secretAccessKey,
		WalletPublicKey: hex.EncodeToString(options.NeoFSKey.PublicKey().Bytes()),
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err = enc.Encode(ir); err != nil {
		return err
	}

	if options.AwsCliCredentialsFile != "" {
		profileName := "authmate_cred_" + accessKeyID
		if _, err = os.Stat(options.AwsCliCredentialsFile); os.IsNotExist(err) {
			profileName = "default"
		}
		file, err := os.OpenFile(options.AwsCliCredentialsFile, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
		if err != nil {
			return fmt.Errorf("couldn't open aws cli credentials file: %w", err)
		}
		defer file.Close()
		if _, err = fmt.Fprintf(file, "\n[%s]\naws_access_key_id = %s\naws_secret_access_key = %s\n",
			profileName, accessKeyID, secretAccessKey); err != nil {
			return fmt.Errorf("fails to write to file: %w", err)
		}
	}
	return nil
}

// ObtainSecret receives an existing secret access key from NeoFS and
// writes to io.Writer the secret access key.
func (a *Agent) ObtainSecret(ctx context.Context, options *ObtainSecretOptions) (*ObtainingResult, error) {
	resolvedContracts, err := contracts.ResolveContracts(ctx, a.log, options.RPCHTTPEndpoints)
	if err != nil {
		return nil, fmt.Errorf("resolve contracts failed: %w", err)
	}
	defer resolvedContracts.Close()

	bearerCreds := tokens.New(a.neoFS, options.GatePrivateKey, cache.DefaultAccessBoxConfig(a.log),
		contracts.NewNNSResolver(resolvedContracts.NNSContractReader), resolvedContracts.AccessBoxContractReader)

	accessKeyID, err := accessbox.ParseAccessKeyID(options.SecretAddress)
	if err != nil {
		return nil, fmt.Errorf("parse access key ID: %w", err)
	}

	box, err := bearerCreds.GetBox(ctx, accessKeyID)
	if err != nil {
		return nil, fmt.Errorf("failed to get tokens: %w", err)
	}

	return &ObtainingResult{
		SecretAccessKey: box.Gate.AccessKey,
		SessionTokenV2:  box.Gate.SessionTokenV2,
	}, nil
}

func createTokens(options *IssueSecretOptions, lifetime lifetimeOptions, secret []byte) ([]*accessbox.GateData, error) {
	var gates []*accessbox.GateData

	if !options.SkipSessionRules {
		contexts, err := BuildContexts(options.SessionTokenRules)
		if err != nil {
			return nil, err
		}

		signer := user.NewAutoIDSignerRFC6979(options.NeoFSKey.PrivateKey)

		sessionTokensV2, err := BuildUnsignedTokens(TokenParams{
			Issuer:          signer.UserID(),
			GatesPublicKeys: options.GatesPublicKeys,
			Contexts:        contexts,
			IssuedAt:        lifetime.IssuedAt,
			ExpireAt:        lifetime.ExpireAt,
			Secret:          secret,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to build session token v2: %w", err)
		}

		for i := range sessionTokensV2 {
			if err = sessionTokensV2[i].Sign(signer); err != nil {
				return nil, fmt.Errorf("failed to sign session token v2: %w", err)
			}

			gates = append(gates, &accessbox.GateData{SessionTokenV2: &sessionTokensV2[i]})
		}
	}

	return gates, nil
}
