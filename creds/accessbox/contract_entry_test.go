package accessbox

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	internalaccessbox "github.com/nspcc-dev/neofs-s3-gw/internal/accessbox"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/stretchr/testify/require"
)

func TestS3ContractEntryRoundTrip(t *testing.T) {
	gateKeys, targets := newGateKeys(t)
	secret := generateSecret()

	var appData bytes.Buffer
	for _, gateKey := range gateKeys {
		enc, err := internalaccessbox.EncryptV2(gateKey.PublicKey(), secret)
		require.NoError(t, err)
		_, err = appData.Write(enc)
		require.NoError(t, err)
	}

	gates, issuer := newGates(t, targets, appData.Bytes())
	entry, err := PackS3ContractEntry("team-a", gates[0])
	require.NoError(t, err)

	data, err := entry.Marshal()
	require.NoError(t, err)

	var decoded S3ContractEntry
	require.NoError(t, decoded.Unmarshal(data))
	require.EqualValues(t, S3ContractEntryCurrentVersion, decoded.Version)
	require.Equal(t, "team-a", decoded.Namespace)

	for i, gateKey := range gateKeys {
		box, err := decoded.GetBox(gateKey, nil)
		require.NoError(t, err, "gate %d", i)
		require.Equal(t, "team-a", box.Namespace)
		require.NotNil(t, box.Gate)
		require.Equal(t, issuer, box.Gate.SessionTokenV2.OriginalIssuer())
		require.Equal(t, hex.EncodeToString(secret), box.Gate.AccessKey)
		require.Empty(t, box.Policies)
	}
}

func TestS3ContractEntryValidation(t *testing.T) {
	t.Run("unsupported version", func(t *testing.T) {
		entry := &S3ContractEntry{
			Version:    S3ContractEntryCurrentVersion + 1,
			GateTokens: []byte{1},
		}
		_, err := entry.Marshal()
		require.ErrorIs(t, err, ErrInvalidS3ContractEntry)
		require.ErrorContains(t, err, "unsupported version")
	})

	t.Run("missing gate tokens", func(t *testing.T) {
		var entry S3ContractEntry
		err := entry.Unmarshal([]byte{0x08, byte(S3ContractEntryCurrentVersion)})
		require.ErrorIs(t, err, ErrInvalidS3ContractEntry)
		require.ErrorContains(t, err, "gate tokens are required")
	})

	t.Run("malformed gate tokens", func(t *testing.T) {
		entry := &S3ContractEntry{
			Version:    S3ContractEntryCurrentVersion,
			GateTokens: []byte{0xff},
		}
		_, err := entry.Marshal()
		require.ErrorIs(t, err, ErrInvalidS3ContractEntry)
	})

	t.Run("invalid namespace", func(t *testing.T) {
		_, err := PackS3ContractEntry(string([]byte{0xff}), &GateData{SessionTokenV2: &session.Token{}})
		require.ErrorIs(t, err, ErrInvalidS3ContractEntry)
		require.ErrorContains(t, err, "namespace is not valid UTF-8")
	})
}

func TestS3ContractEntryAuthorityError(t *testing.T) {
	gateKeys, targets := newGateKeys(t)
	secret := generateSecret()

	appData := bytes.NewBuffer(make([]byte, internalaccessbox.EncryptedSecretLengthV2))
	for _, gateKey := range gateKeys {
		enc, err := internalaccessbox.EncryptV2(gateKey.PublicKey(), secret)
		require.NoError(t, err)
		_, err = appData.Write(enc)
		require.NoError(t, err)
	}

	targets = append([]session.Target{session.NewTargetNamed("gates.neofs")}, targets...)
	gates, _ := newGates(t, targets, appData.Bytes())
	entry, err := PackS3ContractEntry("", gates[0])
	require.NoError(t, err)

	_, err = entry.GetBox(gateKeys[0], failingResolver{})
	require.ErrorIs(t, err, ErrAuthorityCheck)
}

func TestS3ContractEntryWrongGateway(t *testing.T) {
	gateKeys, targets := newGateKeys(t)
	secret := generateSecret()

	var appData bytes.Buffer
	for _, gateKey := range gateKeys {
		enc, err := internalaccessbox.EncryptV2(gateKey.PublicKey(), secret)
		require.NoError(t, err)
		_, err = appData.Write(enc)
		require.NoError(t, err)
	}

	gates, _ := newGates(t, targets, appData.Bytes())
	entry, err := PackS3ContractEntry("", gates[0])
	require.NoError(t, err)

	other, err := keys.NewPrivateKey()
	require.NoError(t, err)
	_, err = entry.GetBox(other, nil)
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrAuthorityCheck))
}
