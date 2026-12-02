package accessbox

import (
	"errors"
	"fmt"
	"strings"

	"github.com/mr-tron/base58"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
)

const (
	// ContractAccessBoxIDSize is the size in bytes of an Access Box contract
	// identifier.
	ContractAccessBoxIDSize = 16
)

type (
	// AccessKeyIDSource identifies the storage addressed by an S3 access-key
	// ID.
	AccessKeyIDSource string

	// AccessKeyID is a parsed S3 access-key ID. Its contents are only available
	// through the accessor corresponding to Source.
	AccessKeyID struct {
		source        AccessKeyIDSource
		legacyAddress oid.Address
		contractID    [ContractAccessBoxIDSize]byte
	}
)

const (
	// AccessKeyIDSourceLegacy identifies a CID0OID legacy access-box ID.
	AccessKeyIDSourceLegacy AccessKeyIDSource = "legacy"
	// AccessKeyIDSourceContract identifies a raw Base58 16-byte Access Box
	// contract ID.
	AccessKeyIDSourceContract AccessKeyIDSource = "contract"
)

var (
	// ErrInvalidAccessKeyID is returned when an S3 access-key ID is neither a
	// valid legacy CID0OID ID nor a canonical raw Base58 Access Box contract ID.
	ErrInvalidAccessKeyID = errors.New("invalid access key ID")
)

// ParseAccessKeyID parses an S3 access-key ID and identifies its storage
// source.
//
// Contract IDs encode exactly 16 raw bytes in Base58. Legacy CID0OID IDs have
// one literal '0' separator, which Base58 does not use. The formats are
// selected by this delimiter, rather than by trying one storage source after
// another.
func ParseAccessKeyID(value string) (AccessKeyID, error) {
	if strings.Contains(value, "0") {
		return parseLegacyAccessKeyID(value)
	}

	return parseContractAccessKeyID(value)
}

// NewLegacyAccessKeyID creates a legacy access-key ID from an object address.
// It is useful for callers that only support object-stored access boxes.
func NewLegacyAccessKeyID(address oid.Address) AccessKeyID {
	return AccessKeyID{
		source:        AccessKeyIDSourceLegacy,
		legacyAddress: address,
	}
}

// EncodeContractAccessKeyID encodes a raw Access Box contract identifier for
// use as an S3 access-key ID.
func EncodeContractAccessKeyID(id []byte) (string, error) {
	if err := checkContractAccessBoxIDSize(id); err != nil {
		return "", err
	}

	return base58.Encode(id), nil
}

// Source returns the storage source identified by the access-key ID.
func (x AccessKeyID) Source() AccessKeyIDSource {
	return x.source
}

// LegacyAddress returns the legacy object address and true when Source is
// [AccessKeyIDSourceLegacy].
func (x AccessKeyID) LegacyAddress() (oid.Address, bool) {
	return x.legacyAddress, x.source == AccessKeyIDSourceLegacy
}

// ContractID returns a copy of the 16-byte Access Box contract ID and true
// when Source is [AccessKeyIDSourceContract].
func (x AccessKeyID) ContractID() ([]byte, bool) {
	if x.source != AccessKeyIDSourceContract {
		return nil, false
	}

	return append([]byte(nil), x.contractID[:]...), true
}

func parseLegacyAccessKeyID(value string) (AccessKeyID, error) {
	if strings.Count(value, "0") != 1 {
		return AccessKeyID{}, fmt.Errorf("%w: legacy ID must contain one separator", ErrInvalidAccessKeyID)
	}

	addr, err := oid.DecodeAddressString(strings.ReplaceAll(value, "0", "/"))
	if err != nil {
		return AccessKeyID{}, fmt.Errorf("%w: decode legacy address: %w", ErrInvalidAccessKeyID, err)
	}

	return AccessKeyID{
		source:        AccessKeyIDSourceLegacy,
		legacyAddress: addr,
	}, nil
}

func parseContractAccessKeyID(value string) (AccessKeyID, error) {
	id, err := base58.Decode(value)
	if err != nil {
		return AccessKeyID{}, fmt.Errorf("%w: decode contract ID: %w", ErrInvalidAccessKeyID, err)
	}
	if err = checkContractAccessBoxIDSize(id); err != nil {
		return AccessKeyID{}, err
	}

	var contractID [ContractAccessBoxIDSize]byte
	copy(contractID[:], id)

	return AccessKeyID{
		source:     AccessKeyIDSourceContract,
		contractID: contractID,
	}, nil
}

func checkContractAccessBoxIDSize(id []byte) error {
	if len(id) != ContractAccessBoxIDSize {
		return fmt.Errorf("%w: contract ID length %d", ErrInvalidAccessKeyID, len(id))
	}

	return nil
}
