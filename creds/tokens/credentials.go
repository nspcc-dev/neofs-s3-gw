package tokens

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neo-go/pkg/rpcclient/unwrap"
	rpcaccessbox "github.com/nspcc-dev/neofs-contract/rpc/accessbox"
	"github.com/nspcc-dev/neofs-s3-gw/api/cache"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	apistatus "github.com/nspcc-dev/neofs-sdk-go/client/status"
	cid "github.com/nspcc-dev/neofs-sdk-go/container/id"
	"github.com/nspcc-dev/neofs-sdk-go/object"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/nspcc-dev/neofs-sdk-go/user"
)

type (
	// Credentials is a bearer token get/put interface.
	Credentials interface {
		GetBox(context.Context, accessbox.AccessKeyID) (*accessbox.Box, error)
		Put(context.Context, cid.ID, user.ID, *accessbox.AccessBox, time.Time, ...*keys.PublicKey) (oid.Address, error)
	}

	cred struct {
		key      *keys.PrivateKey
		neoFS    NeoFS
		cache    *cache.AccessBoxCache
		resolver session.NNSResolver
		contract AccessBoxContractReader
	}
)

// PrmObjectCreate groups parameters of objects created by credential tool.
type PrmObjectCreate struct {
	// NeoFS identifier of the object creator.
	Creator user.ID

	// NeoFS container to store the object.
	Container cid.ID

	// File path.
	Filepath string

	// Object expiration time.
	ExpirationTime time.Time

	// Object payload.
	Payload []byte
}

// NeoFS represents virtual connection to NeoFS network.
type NeoFS interface {
	// CreateObject creates and saves a parameterized object in the specified
	// NeoFS container from a specific user. It sets 'Timestamp' attribute to the current time.
	// It returns the ID of the saved object.
	//
	// It returns exactly one non-nil value. It returns any error encountered which
	// prevented the object from being created.
	CreateObject(context.Context, PrmObjectCreate) (oid.ID, error)

	// ReadObject reads payload and header of the object from NeoFS network by address
	// into memory.
	//
	// It returns any error encountered which prevented the object payload from being read.
	// It wraps [ErrInvalidAccessBox] if reading is denied or the object is too big.
	ReadObject(context.Context, oid.Address) ([]byte, *object.Object, error)
}

// AccessBoxContractReader reads access boxes from the Access Box contract.
// It is satisfied by accessbox.ContractReader generated from the contract
// manifest.
type AccessBoxContractReader interface {
	Get(id, key []byte) ([]byte, error)
	GetInfo(id []byte) (*rpcaccessbox.AccessboxRecord, error)
}

const (
	attributeNamespace = "namespace"
)

var (
	// ErrEmptyPublicKeys is returned when no HCS keys are provided.
	ErrEmptyPublicKeys = errors.New("HCS public keys could not be empty")
	// ErrEmptyBearerToken is returned when no bearer token is provided.
	ErrEmptyBearerToken = errors.New("bearer token could not be empty")
	// ErrInvalidAccessBox is returned when data is not an access box
	// usable by this gateway: missing, unreadable, malformed or issued for
	// other gateways.
	ErrInvalidAccessBox = errors.New("invalid access box")
	// ErrAccessBoxContractUnavailable is returned when a contract access-box ID
	// is used but the gateway was not configured with an Access Box contract
	// reader.
	ErrAccessBoxContractUnavailable = errors.New("access box contract reader is unavailable")
	// ErrNeoFSUnavailable is returned when a legacy access-box ID is used but
	// no NeoFS client is configured.
	ErrNeoFSUnavailable = errors.New("NeoFS client is unavailable")
)

// New creates a Credentials instance that can read both legacy NeoFS-object
// access boxes and Access Box contract records.
func New(neoFS NeoFS, key *keys.PrivateKey, config *cache.Config, resolver session.NNSResolver, contract AccessBoxContractReader) Credentials {
	// A nil *rpcaccessbox.ContractReader becomes a non-nil interface when it is
	// passed by ResolvedContracts. Normalize it here so contract IDs report the
	// documented unavailable-reader error instead of panicking on GetInfo.
	if reader, ok := contract.(*rpcaccessbox.ContractReader); ok && reader == nil {
		contract = nil
	}

	return &cred{neoFS: neoFS, key: key, cache: cache.NewAccessBoxCache(config), resolver: resolver, contract: contract}
}

// GetBox reads an access box from the storage selected by id.
func (c *cred) GetBox(ctx context.Context, id accessbox.AccessKeyID) (*accessbox.Box, error) {
	switch id.Source() {
	case accessbox.AccessKeyIDSourceLegacy:
		addr, ok := id.LegacyAddress()
		if !ok {
			return nil, fmt.Errorf("%w: invalid legacy access-key ID", ErrInvalidAccessBox)
		}

		return c.getLegacyBox(ctx, addr)
	case accessbox.AccessKeyIDSourceContract:
		contractID, ok := id.ContractID()
		if !ok {
			return nil, fmt.Errorf("%w: invalid contract access-key ID", ErrInvalidAccessBox)
		}

		return c.getContractBox(contractID)
	default:
		return nil, fmt.Errorf("%w: unsupported access-key ID source %q", ErrInvalidAccessBox, id.Source())
	}
}

func (c *cred) getLegacyBox(ctx context.Context, addr oid.Address) (*accessbox.Box, error) {
	cacheKey := cache.LegacyAccessBoxCacheKey(addr)
	cachedBox := c.cache.Get(cacheKey)
	if cachedBox != nil {
		return cachedBox, nil
	}

	box, namespace, err := c.getAccessBox(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("get access box: %w", err)
	}

	cachedBox, err = box.GetBox(c.key, c.resolver)
	if err != nil {
		if !errors.Is(err, accessbox.ErrAuthorityCheck) {
			err = fmt.Errorf("%w: %w", ErrInvalidAccessBox, err)
		}
		return nil, fmt.Errorf("get box: %w", err)
	}

	cachedBox.Namespace = namespace

	if err = c.cache.Put(cacheKey, cachedBox); err != nil {
		return nil, fmt.Errorf("put box into cache: %w", err)
	}

	return cachedBox, nil
}

func (c *cred) getContractBox(id []byte) (*accessbox.Box, error) {
	if c.contract == nil {
		return nil, ErrAccessBoxContractUnavailable
	}

	cacheKey := cache.ContractAccessBoxCacheKey(id)
	if cachedBox := c.cache.Get(cacheKey); cachedBox != nil {
		return cachedBox, nil
	}

	record, err := c.contract.GetInfo(id)
	if err != nil {
		if errors.Is(err, unwrap.ErrNull) {
			return nil, fmt.Errorf("get access box info: %w", ErrInvalidAccessBox)
		}
		return nil, fmt.Errorf("get access box info: %w", err)
	}
	if record == nil {
		return nil, fmt.Errorf("get access box info: %w", ErrInvalidAccessBox)
	}
	if !bytes.Equal(record.ID, id) {
		return nil, fmt.Errorf("get access box info: %w: ID mismatch", ErrInvalidAccessBox)
	}
	if record.Category != accessbox.S3ContractCategory {
		return nil, fmt.Errorf("get access box info: %w: category %q", ErrInvalidAccessBox, record.Category)
	}

	expiresAt, err := accessBoxContractExpiry(record, time.Now())
	if err != nil {
		return nil, fmt.Errorf("get access box info: %w", err)
	}

	data, err := c.contract.Get(id, c.key.PublicKey().Bytes())
	if err != nil {
		if errors.Is(err, unwrap.ErrNull) {
			return nil, fmt.Errorf("get access box: %w", ErrInvalidAccessBox)
		}
		return nil, fmt.Errorf("get access box: %w", err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("get access box: %w", ErrInvalidAccessBox)
	}

	var entry accessbox.S3ContractEntry
	if err = entry.Unmarshal(data); err != nil {
		return nil, fmt.Errorf("unmarshal access box: %w: %w", ErrInvalidAccessBox, err)
	}

	box, err := entry.GetBox(c.key, c.resolver)
	if err != nil {
		if !errors.Is(err, accessbox.ErrAuthorityCheck) {
			err = fmt.Errorf("%w: %w", ErrInvalidAccessBox, err)
		}
		return nil, fmt.Errorf("get box: %w", err)
	}

	if err = c.cache.PutUntil(cacheKey, box, expiresAt); err != nil {
		return nil, fmt.Errorf("put box into cache: %w", err)
	}

	return box, nil
}

func accessBoxContractExpiry(record *rpcaccessbox.AccessboxRecord, now time.Time) (time.Time, error) {
	if record.ExpiresAt == nil || !record.ExpiresAt.IsInt64() {
		return time.Time{}, fmt.Errorf("%w: invalid expiry", ErrInvalidAccessBox)
	}

	expiresAt := time.UnixMilli(record.ExpiresAt.Int64())
	if !expiresAt.After(now) {
		return time.Time{}, fmt.Errorf("%w: expired", ErrInvalidAccessBox)
	}

	return expiresAt, nil
}

func (c *cred) getAccessBox(ctx context.Context, addr oid.Address) (*accessbox.AccessBox, string, error) {
	if c.neoFS == nil {
		return nil, "", ErrNeoFSUnavailable
	}

	data, head, err := c.neoFS.ReadObject(ctx, addr)
	if err != nil {
		if errors.Is(err, apistatus.ErrObjectNotFound) ||
			errors.Is(err, apistatus.ErrObjectAlreadyRemoved) ||
			errors.Is(err, apistatus.ErrContainerNotFound) ||
			errors.Is(err, apistatus.ErrObjectOutOfRange) {
			err = fmt.Errorf("%w: %w", ErrInvalidAccessBox, err)
		}
		return nil, "", fmt.Errorf("read payload: %w", err)
	}

	// decode access box
	var box accessbox.AccessBox
	if err = box.Unmarshal(data); err != nil {
		return nil, "", fmt.Errorf("unmarhal access box: %w: %w", ErrInvalidAccessBox, err)
	}

	var namespace string
	for _, attribute := range head.Attributes() {
		if attribute.Key() == attributeNamespace {
			namespace = attribute.Value()
			break
		}
	}

	return &box, namespace, nil
}

func (c *cred) Put(ctx context.Context, idCnr cid.ID, issuer user.ID, box *accessbox.AccessBox, expiration time.Time, keys ...*keys.PublicKey) (oid.Address, error) {
	if len(keys) == 0 {
		return oid.Address{}, ErrEmptyPublicKeys
	} else if box == nil {
		return oid.Address{}, ErrEmptyBearerToken
	}
	data, err := box.Marshal()
	if err != nil {
		return oid.Address{}, fmt.Errorf("marshall box: %w", err)
	}

	idObj, err := c.neoFS.CreateObject(ctx, PrmObjectCreate{
		Creator:        issuer,
		Container:      idCnr,
		Filepath:       strconv.FormatInt(time.Now().Unix(), 10) + "_access.box",
		ExpirationTime: expiration,
		Payload:        data,
	})
	if err != nil {
		return oid.Address{}, fmt.Errorf("create object: %w", err)
	}

	return oid.NewAddress(idCnr, idObj), nil
}
