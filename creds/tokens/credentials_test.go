package tokens

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/mr-tron/base58"
	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neo-go/pkg/rpcclient/unwrap"
	rpcaccessbox "github.com/nspcc-dev/neofs-contract/rpc/accessbox"
	"github.com/nspcc-dev/neofs-s3-gw/api/cache"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	internalbox "github.com/nspcc-dev/neofs-s3-gw/internal/accessbox"
	apistatus "github.com/nspcc-dev/neofs-sdk-go/client/status"
	"github.com/nspcc-dev/neofs-sdk-go/object"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	oidtest "github.com/nspcc-dev/neofs-sdk-go/object/id/test"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/nspcc-dev/neofs-sdk-go/user"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

type neoFSStub struct {
	NeoFS
	payload []byte
	err     error
}

func (s *neoFSStub) ReadObject(context.Context, oid.Address) ([]byte, *object.Object, error) {
	if s.err != nil {
		return nil, nil, s.err
	}
	return s.payload, new(object.Object), nil
}

type resolverStub struct {
	err error
}

func (s resolverStub) HasUser(string, user.ID) (bool, error) {
	return false, s.err
}

type contractStub struct {
	data    []byte
	getErr  error
	info    *rpcaccessbox.AccessboxRecord
	infoErr error

	getIDs  [][]byte
	getKeys [][]byte
	infoIDs [][]byte
}

func (s *contractStub) Get(id, key []byte) ([]byte, error) {
	s.getIDs = append(s.getIDs, append([]byte(nil), id...))
	s.getKeys = append(s.getKeys, append([]byte(nil), key...))
	if s.getErr != nil {
		return nil, s.getErr
	}

	return s.data, nil
}

func (s *contractStub) GetInfo(id []byte) (*rpcaccessbox.AccessboxRecord, error) {
	s.infoIDs = append(s.infoIDs, append([]byte(nil), id...))
	if s.infoErr != nil {
		return nil, s.infoErr
	}

	return s.info, nil
}

// newBox returns a marshaled access box issued for the gate key. The gate is
// the last token subject, after the given ones.
func newBox(t *testing.T, gateKey *keys.PrivateKey, subjects ...session.Target) []byte {
	issuerKey, err := keys.NewPrivateKey()
	require.NoError(t, err)
	issuer := user.NewAutoIDSignerRFC6979(issuerKey.PrivateKey)

	enc, err := internalbox.EncryptV2(gateKey.PublicKey(), make([]byte, 32))
	require.NoError(t, err)

	appData := make([]byte, len(subjects)*len(enc))
	appData = append(appData, enc...)

	var tok session.Token
	tok.SetVersion(session.TokenCurrentVersion)
	tok.SetIssuer(issuer.UserID())
	require.NoError(t, tok.SetSubjects(append(subjects, session.NewTargetUser(user.NewFromScriptHash(gateKey.GetScriptHash())))))
	require.NoError(t, tok.SetAppData(appData))
	require.NoError(t, tok.Sign(issuer))

	box, err := accessbox.PackTokens([]*accessbox.GateData{{SessionTokenV2: &tok}})
	require.NoError(t, err)

	data, err := box.Marshal()
	require.NoError(t, err)

	return data
}

func newContractEntry(t *testing.T, gateKey *keys.PrivateKey, namespace string) []byte {
	t.Helper()

	var box accessbox.AccessBox
	require.NoError(t, box.Unmarshal(newBox(t, gateKey)))
	gate, err := box.GetTokens(gateKey, nil)
	require.NoError(t, err)

	entry, err := accessbox.PackS3ContractEntry(namespace, gate)
	require.NoError(t, err)
	data, err := entry.Marshal()
	require.NoError(t, err)

	return data
}

func newContractAccessKeyID(t *testing.T, id []byte) accessbox.AccessKeyID {
	t.Helper()

	accessKeyID, err := accessbox.ParseAccessKeyID(base58.Encode(id))
	require.NoError(t, err)

	return accessKeyID
}

func TestGetBoxErrors(t *testing.T) {
	gateKey, err := keys.NewPrivateKey()
	require.NoError(t, err)
	otherKey, err := keys.NewPrivateKey()
	require.NoError(t, err)

	// What a storage node answers when it has lost the FS chain.
	var nodeFailure apistatus.BadRequest
	nodeFailure.SetMessage("connection to the RPC node has been lost")

	t.Run("valid", func(t *testing.T) {
		c := New(&neoFSStub{payload: newBox(t, gateKey)}, gateKey, cache.DefaultAccessBoxConfig(zap.NewNop()), nil, nil)
		_, err := c.GetBox(context.Background(), accessbox.NewLegacyAccessKeyID(oidtest.Address()))
		require.NoError(t, err)
	})

	t.Run("NeoFS client unavailable", func(t *testing.T) {
		c := New(nil, gateKey, cache.DefaultAccessBoxConfig(zap.NewNop()), nil, nil)
		_, err := c.GetBox(context.Background(), accessbox.NewLegacyAccessKeyID(oidtest.Address()))
		require.ErrorIs(t, err, ErrNeoFSUnavailable)
	})

	for _, tc := range []struct {
		name     string
		neoFS    neoFSStub
		resolver session.NNSResolver
		invalid  bool
	}{
		{name: "object not found", neoFS: neoFSStub{err: fmt.Errorf("read: %w", apistatus.ErrObjectNotFound)}, invalid: true},
		{name: "object removed", neoFS: neoFSStub{err: fmt.Errorf("read: %w", apistatus.ErrObjectAlreadyRemoved)}, invalid: true},
		{name: "container not found", neoFS: neoFSStub{err: fmt.Errorf("read: %w", apistatus.ErrContainerNotFound)}, invalid: true},
		{name: "empty object", neoFS: neoFSStub{err: fmt.Errorf("read: %w", apistatus.ErrObjectOutOfRange)}, invalid: true},
		{name: "marked by NeoFS", neoFS: neoFSStub{err: fmt.Errorf("%w: access denied", ErrInvalidAccessBox)}, invalid: true},
		{name: "not a box", neoFS: neoFSStub{payload: []byte("not a box")}, invalid: true},
		{name: "unsupported version", neoFS: neoFSStub{payload: []byte{}}, invalid: true},
		{name: "other gate", neoFS: neoFSStub{payload: newBox(t, otherKey)}, invalid: true},
		{name: "node failure", neoFS: neoFSStub{err: fmt.Errorf("read: %w", nodeFailure)}},
		{name: "connection failure", neoFS: neoFSStub{err: errors.New("connection refused")}},
		{
			name:     "resolver failure",
			neoFS:    neoFSStub{payload: newBox(t, gateKey, session.NewTargetNamed("gates.neofs"))},
			resolver: resolverStub{err: errors.New("resolver failure")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(&tc.neoFS, gateKey, cache.DefaultAccessBoxConfig(zap.NewNop()), tc.resolver, nil)

			_, err := c.GetBox(context.Background(), accessbox.NewLegacyAccessKeyID(oidtest.Address()))
			require.Error(t, err)
			require.Equal(t, tc.invalid, errors.Is(err, ErrInvalidAccessBox), err)
		})
	}
}

func TestGetContractBox(t *testing.T) {
	gateKey, err := keys.NewPrivateKey()
	require.NoError(t, err)
	id := []byte("0123456789abcdef")
	expiresAt := time.Now().Add(time.Hour)
	contract := &contractStub{
		data: newContractEntry(t, gateKey, "namespace"),
		info: &rpcaccessbox.AccessboxRecord{
			ID:        id,
			Category:  accessbox.S3ContractCategory,
			ExpiresAt: big.NewInt(expiresAt.UnixMilli()),
		},
	}
	c := New(nil, gateKey, cache.DefaultAccessBoxConfig(zap.NewNop()), nil, contract)

	box, err := c.GetBox(context.Background(), newContractAccessKeyID(t, id))
	require.NoError(t, err)
	require.Equal(t, "namespace", box.Namespace)
	require.Equal(t, id, contract.infoIDs[0])
	require.Equal(t, id, contract.getIDs[0])
	require.Equal(t, gateKey.PublicKey().Bytes(), contract.getKeys[0])

	// The second read is served from a contract-source-specific cache key.
	_, err = c.GetBox(context.Background(), newContractAccessKeyID(t, id))
	require.NoError(t, err)
	require.Len(t, contract.infoIDs, 1)
	require.Len(t, contract.getIDs, 1)
}

func TestGetContractBoxErrors(t *testing.T) {
	gateKey, err := keys.NewPrivateKey()
	require.NoError(t, err)
	id := []byte("0123456789abcdef")
	validInfo := func() *rpcaccessbox.AccessboxRecord {
		return &rpcaccessbox.AccessboxRecord{
			ID:        id,
			Category:  accessbox.S3ContractCategory,
			ExpiresAt: big.NewInt(time.Now().Add(time.Hour).UnixMilli()),
		}
	}

	for _, tc := range []struct {
		name         string
		contract     *contractStub
		invalid      bool
		getCallCount int
	}{
		{
			name:     "missing record",
			contract: &contractStub{},
			invalid:  true,
		},
		{
			name:     "missing record reported as null",
			contract: &contractStub{infoErr: unwrap.ErrNull},
			invalid:  true,
		},
		{
			name:     "record reader failure",
			contract: &contractStub{infoErr: errors.New("connection refused")},
		},
		{
			name: "wrong category",
			contract: &contractStub{info: &rpcaccessbox.AccessboxRecord{
				ID: id, Category: "session", ExpiresAt: big.NewInt(time.Now().Add(time.Hour).UnixMilli()),
			}},
			invalid: true,
		},
		{
			name: "expired",
			contract: &contractStub{info: &rpcaccessbox.AccessboxRecord{
				ID: id, Category: accessbox.S3ContractCategory, ExpiresAt: big.NewInt(time.Now().Add(-time.Second).UnixMilli()),
			}},
			invalid: true,
		},
		{
			name: "record ID mismatch",
			contract: &contractStub{info: &rpcaccessbox.AccessboxRecord{
				ID: []byte("fedcba9876543210"), Category: accessbox.S3ContractCategory, ExpiresAt: big.NewInt(time.Now().Add(time.Hour).UnixMilli()),
			}},
			invalid: true,
		},
		{
			name:         "missing entry",
			contract:     &contractStub{info: validInfo(), getErr: unwrap.ErrNull},
			invalid:      true,
			getCallCount: 1,
		},
		{
			name:         "malformed entry",
			contract:     &contractStub{info: validInfo(), data: []byte("not an entry")},
			invalid:      true,
			getCallCount: 1,
		},
		{
			name:         "reader failure",
			contract:     &contractStub{info: validInfo(), getErr: errors.New("connection refused")},
			getCallCount: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(nil, gateKey, cache.DefaultAccessBoxConfig(zap.NewNop()), nil, tc.contract)

			_, err := c.GetBox(context.Background(), newContractAccessKeyID(t, id))
			require.Error(t, err)
			require.Equal(t, tc.invalid, errors.Is(err, ErrInvalidAccessBox), err)
			require.Len(t, tc.contract.getIDs, tc.getCallCount)
		})
	}

	t.Run("reader unavailable", func(t *testing.T) {
		c := New(nil, gateKey, cache.DefaultAccessBoxConfig(zap.NewNop()), nil, nil)
		_, err := c.GetBox(context.Background(), newContractAccessKeyID(t, id))
		require.ErrorIs(t, err, ErrAccessBoxContractUnavailable)
	})

	t.Run("typed-nil reader unavailable", func(t *testing.T) {
		var contract *rpcaccessbox.ContractReader
		c := New(nil, gateKey, cache.DefaultAccessBoxConfig(zap.NewNop()), nil, contract)
		_, err := c.GetBox(context.Background(), newContractAccessKeyID(t, id))
		require.ErrorIs(t, err, ErrAccessBoxContractUnavailable)
	})
}
