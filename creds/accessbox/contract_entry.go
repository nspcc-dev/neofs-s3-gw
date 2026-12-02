package accessbox

import (
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/nspcc-dev/neofs-sdk-go/user"
	"google.golang.org/protobuf/proto"
)

const (
	// S3ContractCategory identifies S3 Gateway access boxes in the generic
	// Access Box contract.
	S3ContractCategory = "s3"

	// S3ContractEntryCurrentVersion is the current S3 Gateway contract-entry
	// wire-format version.
	S3ContractEntryCurrentVersion uint32 = 1
)

var (
	// ErrInvalidS3ContractEntry is returned when data does not encode a valid
	// S3 Gateway contract entry supported by this version of the gateway.
	ErrInvalidS3ContractEntry = errors.New("invalid S3 contract entry")
)

// PackS3ContractEntry creates a contract entry for one signed session-token
// group. The same entry can be stored under every gateway public key covered by
// the token. Namespace is used by S3 Gateway for bucket-name isolation and is
// equivalent to the namespace attribute on legacy access-box objects. An empty
// namespace represents the default namespace.
func PackS3ContractEntry(namespace string, gate *GateData) (*S3ContractEntry, error) {
	if gate == nil || gate.SessionTokenV2 == nil {
		return nil, fmt.Errorf("%w: session token v2 is required", ErrInvalidS3ContractEntry)
	}
	if !utf8.ValidString(namespace) {
		return nil, fmt.Errorf("%w: namespace is not valid UTF-8", ErrInvalidS3ContractEntry)
	}

	boxGate, err := encodeGateV2(&TokensV2{SessionTokenV2: gate.SessionTokenV2.Marshal()})
	if err != nil {
		return nil, fmt.Errorf("%w: encode gate tokens: %w", ErrInvalidS3ContractEntry, err)
	}

	return &S3ContractEntry{
		Version:    S3ContractEntryCurrentVersion,
		GateTokens: boxGate.Tokens,
		Namespace:  namespace,
	}, nil
}

// Marshal returns the wire-format of S3ContractEntry.
func (x *S3ContractEntry) Marshal() ([]byte, error) {
	if err := x.validate(); err != nil {
		return nil, err
	}

	return proto.Marshal(x)
}

// Unmarshal parses the wire-format of S3ContractEntry and validates the
// contract-entry layer. The enclosed token is fully verified by GetBox.
func (x *S3ContractEntry) Unmarshal(data []byte) error {
	if x == nil {
		return fmt.Errorf("%w: nil entry", ErrInvalidS3ContractEntry)
	}
	if err := proto.Unmarshal(data, x); err != nil {
		return fmt.Errorf("%w: unmarshal: %w", ErrInvalidS3ContractEntry, err)
	}

	return x.validate()
}

// GetBox decrypts and verifies the entry for owner and returns the S3 Gateway
// box data. It preserves the entry namespace separately from the signed
// session token, as legacy access boxes preserve it in their object header.
func (x *S3ContractEntry) GetBox(owner *keys.PrivateKey, resolver session.NNSResolver) (*Box, error) {
	if err := x.validate(); err != nil {
		return nil, err
	}
	if owner == nil {
		return nil, fmt.Errorf("%w: gateway private key is required", ErrInvalidS3ContractEntry)
	}

	gateData, err := decodeGateV2(&AccessBox_Gate{Tokens: x.GateTokens}, owner)
	if err != nil {
		return nil, fmt.Errorf("%w: decode gate tokens: %w", ErrInvalidS3ContractEntry, err)
	}
	if gateData.SessionTokenV2 == nil {
		return nil, fmt.Errorf("%w: session token v2 is null", ErrInvalidS3ContractEntry)
	}

	ownerID := user.NewFromScriptHash(owner.PublicKey().GetScriptHash())
	ok, err := gateData.SessionTokenV2.AssertAuthority(ownerID, resolver)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAuthorityCheck, err)
	}
	if !ok {
		return nil, fmt.Errorf("%w: no gate data for key %x was found", ErrInvalidS3ContractEntry, owner.PublicKey().Bytes())
	}

	return &Box{Gate: gateData, Namespace: x.Namespace}, nil
}

func (x *S3ContractEntry) validate() error {
	if x == nil {
		return fmt.Errorf("%w: nil entry", ErrInvalidS3ContractEntry)
	}
	if x.Version != S3ContractEntryCurrentVersion {
		return fmt.Errorf("%w: unsupported version %d (current: %d)",
			ErrInvalidS3ContractEntry, x.Version, S3ContractEntryCurrentVersion)
	}
	if len(x.GateTokens) == 0 {
		return fmt.Errorf("%w: gate tokens are required", ErrInvalidS3ContractEntry)
	}
	if !utf8.ValidString(x.Namespace) {
		return fmt.Errorf("%w: namespace is not valid UTF-8", ErrInvalidS3ContractEntry)
	}

	var tokens TokensV2
	if err := proto.Unmarshal(x.GateTokens, &tokens); err != nil {
		return fmt.Errorf("%w: unmarshal gate tokens: %w", ErrInvalidS3ContractEntry, err)
	}
	if len(tokens.SessionTokenV2) == 0 {
		return fmt.Errorf("%w: session token v2 is required", ErrInvalidS3ContractEntry)
	}

	var token session.Token
	if err := token.Unmarshal(tokens.SessionTokenV2); err != nil {
		return fmt.Errorf("%w: unmarshal session token v2: %w", ErrInvalidS3ContractEntry, err)
	}

	return nil
}
