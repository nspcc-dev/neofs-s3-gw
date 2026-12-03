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
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	session2 "github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/nspcc-dev/neofs-sdk-go/user"
	"go.uber.org/zap"
)

// PrmContainerCreate groups parameters of containers created by authmate.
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

	// ContainerExists checks container presence in NeoFS by identifier.
	// Returns nil if container exists.
	ContainerExists(context.Context, cid.ID) error

	// CreateContainer creates and saves parameterized container in NeoFS.
	// It sets 'Timestamp' attribute to the current time.
	// It returns the ID of the saved container.
	//
	// The container must be private with GET access for OTHERS group.
	// Creation time should also be stamped.
	//
	// It returns exactly one non-nil value. It returns any error encountered which
	// prevented the container from being created.
	CreateContainer(context.Context, PrmContainerCreate) (cid.ID, error)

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
		Container             ContainerOptions
		NeoFSKey              *keys.PrivateKey
		GatesPublicKeys       []*keys.PublicKey
		SessionTokenRules     []byte
		SkipSessionRules      bool
		Lifetime              time.Duration
		AwsCliCredentialsFile string
		ContainerPolicies     ContainerPolicies
		// UseAccessBoxContract stores the issued access box in the Access Box
		// contract. By default, IssueSecret uses the legacy NeoFS-container
		// storage format.
		UseAccessBoxContract bool
		// Namespace is the S3 Gateway namespace stored in the contract entry.
		Namespace string
		// RPCHTTPEndpoints are used to submit the Access Box contract transaction.
		RPCHTTPEndpoints []string
	}

	// ContainerOptions groups parameters of auth container to put the secret into.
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
		ContainerID     string `json:"container_id,omitempty"`
	}

	// ObtainingResult contains payload for obtainingSecret command.
	ObtainingResult struct {
		SessionTokenV2  *session2.Token `json:"-"`
		SecretAccessKey string          `json:"secret_access_key"`
	}
)

func writeIssuingResult(w io.Writer, result *issuingResult, awsCliCredentialsFile, profileSuffix string) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		return err
	}

	if awsCliCredentialsFile == "" {
		return nil
	}

	profileName := "authmate_cred_" + profileSuffix
	if _, err := os.Stat(awsCliCredentialsFile); os.IsNotExist(err) {
		profileName = "default"
	}
	file, err := os.OpenFile(awsCliCredentialsFile, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		return fmt.Errorf("couldn't open aws cli credentials file: %w", err)
	}
	defer file.Close()
	if _, err = fmt.Fprintf(file, "\n[%s]\naws_access_key_id = %s\naws_secret_access_key = %s\n",
		profileName, result.AccessKeyID, result.SecretAccessKey); err != nil {
		return fmt.Errorf("fails to write to file: %w", err)
	}

	return nil
}

func (a *Agent) checkContainer(ctx context.Context, opts ContainerOptions, idOwner user.ID) (cid.ID, error) {
	if !opts.ID.IsZero() {
		return opts.ID, a.neoFS.ContainerExists(ctx, opts.ID)
	}

	var prm PrmContainerCreate

	err := prm.Policy.DecodeString(opts.PlacementPolicy)
	if err != nil {
		return cid.ID{}, fmt.Errorf("failed to build placement policy: %w", err)
	}

	prm.Owner = idOwner
	prm.FriendlyName = opts.FriendlyName

	cnrID, err := a.neoFS.CreateContainer(ctx, prm)
	if err != nil {
		return cid.ID{}, fmt.Errorf("create container in NeoFS: %w", err)
	}

	return cnrID, nil
}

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

// IssueSecret creates an auth token and writes a new secret access key to w.
//
// By default, the token is stored in a legacy NeoFS access-box object. Set
// [IssueSecretOptions.UseAccessBoxContract] to store it in the Access Box
// contract instead.
func (a *Agent) IssueSecret(ctx context.Context, w io.Writer, options *IssueSecretOptions) error {
	if options == nil {
		return errors.New("issue secret options are required")
	}
	if options.UseAccessBoxContract {
		return a.issueContractSecret(ctx, w, options)
	}

	return a.issueLegacySecret(ctx, w, options)
}

// issueLegacySecret creates an auth token, puts it in the NeoFS network and
// writes a new secret access key to w.
func (a *Agent) issueLegacySecret(ctx context.Context, w io.Writer, options *IssueSecretOptions) error {
	var (
		err error
		box *accessbox.AccessBox
		// https://github.com/nspcc-dev/neofs-node/pull/3671#discussion_r2709969518
		ts = time.Now().Add(-accessBoxClockSkew)

		lifetime = lifetimeOptions{
			IssuedAt: ts,
			ExpireAt: ts.Add(options.Lifetime),
		}
	)

	policies, err := ParseContainerPolicies(options.ContainerPolicies)
	if err != nil {
		return fmt.Errorf("prepare policies: %w", err)
	}

	var (
		secret          = NewSecret()
		secretAccessKey = hex.EncodeToString(secret)
	)

	// Preserve the legacy access-box token timestamps. New contract-backed
	// credentials use the single clock-skew adjustment in issueContractSecret.
	legacyTokenLifetime := lifetime
	legacyTokenLifetime.IssuedAt = legacyTokenLifetime.IssuedAt.Add(-accessBoxClockSkew)
	gatesData, err := createTokens(options, legacyTokenLifetime, secret)
	if err != nil {
		return fmt.Errorf("create tokens: %w", err)
	}

	box, err = accessbox.PackTokens(gatesData)
	if err != nil {
		return fmt.Errorf("pack tokens: %w", err)
	}

	box.ContainerPolicy = policies

	signer := user.NewAutoIDSignerRFC6979(options.NeoFSKey.PrivateKey)
	idOwner := signer.UserID()

	a.log.Info("check container or create", zap.Stringer("cid", options.Container.ID),
		zap.String("friendly_name", options.Container.FriendlyName),
		zap.String("placement_policy", options.Container.PlacementPolicy))
	id, err := a.checkContainer(ctx, options.Container, idOwner)
	if err != nil {
		return fmt.Errorf("check container: %w", err)
	}

	a.log.Info("store bearer token into NeoFS",
		zap.Stringer("owner_tkn", idOwner))

	addr, err := tokens.
		New(a.neoFS, nil, cache.DefaultAccessBoxConfig(a.log), contracts.NewNoOpNNSResolver(), nil).
		Put(ctx, id, idOwner, box, lifetime.ExpireAt, options.GatesPublicKeys...)
	if err != nil {
		return fmt.Errorf("failed to put bearer token: %w", err)
	}

	objID := addr.Object()
	strIDObj := objID.EncodeToString()

	accessKeyID := addr.Container().EncodeToString() + "0" + strIDObj

	ir := &issuingResult{
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secretAccessKey,
		WalletPublicKey: hex.EncodeToString(options.NeoFSKey.PublicKey().Bytes()),
		ContainerID:     id.EncodeToString(),
	}

	return writeIssuingResult(w, ir, options.AwsCliCredentialsFile, strIDObj)
}

// issueContractSecret creates an auth token, stores it in the Access Box
// contract and writes a new secret access key to w.
func (a *Agent) issueContractSecret(ctx context.Context, w io.Writer, options *IssueSecretOptions) error {
	if options.NeoFSKey == nil {
		return errors.New("NeoFS key is required")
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

	return writeIssuingResult(w, ir, options.AwsCliCredentialsFile, accessKeyID)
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

	accessKeyID, err := ParseSecretAddress(options.SecretAddress)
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

// ParseSecretAddress parses an Authmate secret address. It accepts an S3
// access-key ID and the legacy CID/OID address form accepted by older
// Authmate callers.
func ParseSecretAddress(value string) (accessbox.AccessKeyID, error) {
	accessKeyID, err := accessbox.ParseAccessKeyID(value)
	if err == nil {
		return accessKeyID, nil
	}

	// The public API historically accepted an oid.Address string (CID/OID).
	// Keep it working even though the CLI has always emitted CID0OID values.
	addr, legacyErr := oid.DecodeAddressString(value)
	if legacyErr != nil {
		return accessbox.AccessKeyID{}, err
	}

	return accessbox.NewLegacyAccessKeyID(addr), nil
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
