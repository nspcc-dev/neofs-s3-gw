package authmate

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	"github.com/nspcc-dev/neofs-s3-gw/creds/tokens"
	cid "github.com/nspcc-dev/neofs-sdk-go/container/id"
	"github.com/nspcc-dev/neofs-sdk-go/eacl"
	"github.com/nspcc-dev/neofs-sdk-go/object"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/nspcc-dev/neofs-sdk-go/user"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestIssueSecretDefaultsToLegacyAccessBox(t *testing.T) {
	owner, err := keys.NewPrivateKey()
	require.NoError(t, err)
	gate, err := keys.NewPrivateKey()
	require.NoError(t, err)

	containerID := cid.ID{1}
	objectID := oid.ID{2}
	neoFS := &legacyIssueNeoFS{objectID: objectID}
	var out bytes.Buffer

	err = New(zap.NewNop(), neoFS).IssueSecret(context.Background(), &out, &IssueSecretOptions{
		Container: ContainerOptions{
			ID: containerID,
		},
		NeoFSKey:        owner,
		GatesPublicKeys: []*keys.PublicKey{gate.PublicKey()},
		Lifetime:        time.Hour,
		// Contract-only fields must not affect the legacy default path.
		Namespace: string([]byte{0xff}),
		ContainerPolicies: ContainerPolicies{
			"region": "REP 2 IN X CBF 3 SELECT 2 FROM * AS X",
		},
	})
	require.NoError(t, err)
	require.Equal(t, containerID, neoFS.checkedContainer)
	require.Equal(t, containerID, neoFS.objectPrm.Container)
	require.NotEmpty(t, neoFS.objectPrm.Payload)
	require.WithinDuration(t, time.Now().Add(time.Hour-accessBoxClockSkew), neoFS.objectPrm.ExpirationTime, time.Second)

	var got issuingResult
	require.NoError(t, json.Unmarshal(out.Bytes(), &got))
	require.Equal(t, containerID.EncodeToString()+"0"+objectID.EncodeToString(), got.AccessKeyID)
	require.Equal(t, containerID.EncodeToString(), got.ContainerID)
	require.NotEmpty(t, got.SecretAccessKey)

	var box accessbox.AccessBox
	require.NoError(t, box.Unmarshal(neoFS.objectPrm.Payload))
	require.Len(t, box.ContainerPolicy, 1)
}

func TestCheckContainerCreatesLegacyContainer(t *testing.T) {
	owner, err := keys.NewPrivateKey()
	require.NoError(t, err)

	createdID := cid.ID{3}
	neoFS := &legacyIssueNeoFS{createdContainerID: createdID}
	got, err := New(zap.NewNop(), neoFS).checkContainer(context.Background(), ContainerOptions{
		FriendlyName:    "authmate",
		PlacementPolicy: "REP 2 IN X CBF 3 SELECT 2 FROM * AS X",
	}, user.NewAutoIDSignerRFC6979(owner.PrivateKey).UserID())
	require.NoError(t, err)
	require.Equal(t, createdID, got)
	require.Equal(t, "authmate", neoFS.createContainerPrm.FriendlyName)
}

func TestIssueSecretUsesContractValidationOnlyWhenEnabled(t *testing.T) {
	err := New(zap.NewNop(), nil).IssueSecret(context.Background(), &bytes.Buffer{}, &IssueSecretOptions{
		UseAccessBoxContract: true,
	})
	require.ErrorContains(t, err, "NeoFS key is required")
}

func TestParseSecretAddressAcceptsLegacyAddress(t *testing.T) {
	addr := oid.NewAddress(cid.ID{4}, oid.ID{5})

	got, err := ParseSecretAddress(addr.EncodeToString())
	require.NoError(t, err)
	require.False(t, got.IsContractBased())
	gotAddr, ok := got.LegacyAddress()
	require.True(t, ok)
	require.Equal(t, addr, gotAddr)
}

func TestWriteIssuingResult(t *testing.T) {
	result := &issuingResult{
		AccessKeyID:     "access-key-id",
		SecretAccessKey: "secret-access-key",
		WalletPublicKey: "wallet-public-key",
	}

	for _, tc := range []struct {
		name           string
		createFile     bool
		profileSuffix  string
		expectedHeader string
	}{
		{
			name:           "new credentials file uses default profile",
			profileSuffix:  "legacy-object-id",
			expectedHeader: "default",
		},
		{
			name:           "existing credentials file uses supplied suffix",
			createFile:     true,
			profileSuffix:  "legacy-object-id",
			expectedHeader: "authmate_cred_legacy-object-id",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "credentials")
			if tc.createFile {
				require.NoError(t, os.WriteFile(path, []byte("[existing]\n"), 0o600))
			}

			var out bytes.Buffer
			require.NoError(t, writeIssuingResult(&out, result, path, tc.profileSuffix))

			var got issuingResult
			require.NoError(t, json.Unmarshal(out.Bytes(), &got))
			require.Equal(t, *result, got)

			contents, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Contains(t, string(contents), "["+tc.expectedHeader+"]\n")
			require.Contains(t, string(contents), "aws_access_key_id = access-key-id\n")
			require.Contains(t, string(contents), "aws_secret_access_key = secret-access-key\n")
		})
	}
}

type legacyIssueNeoFS struct {
	objectID           oid.ID
	checkedContainer   cid.ID
	createContainerPrm PrmContainerCreate
	createdContainerID cid.ID
	objectPrm          tokens.PrmObjectCreate
}

func (x *legacyIssueNeoFS) ContainerExists(_ context.Context, id cid.ID) error {
	x.checkedContainer = id
	return nil
}

func (x *legacyIssueNeoFS) CreateContainer(_ context.Context, prm PrmContainerCreate) (cid.ID, error) {
	x.createContainerPrm = prm
	return x.createdContainerID, nil
}

func (x *legacyIssueNeoFS) CreateObject(_ context.Context, prm tokens.PrmObjectCreate) (oid.ID, error) {
	x.objectPrm = prm
	return x.objectID, nil
}

func (*legacyIssueNeoFS) ReadObject(context.Context, oid.Address) ([]byte, *object.Object, error) {
	panic("unexpected ReadObject call")
}

func (*legacyIssueNeoFS) SetContainerEACL(context.Context, eacl.Table, *session.Token) error {
	panic("unexpected SetContainerEACL call")
}

func (*legacyIssueNeoFS) ContainerEACL(context.Context, cid.ID) (*eacl.Table, error) {
	panic("unexpected ContainerEACL call")
}
