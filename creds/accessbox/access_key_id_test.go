package accessbox

import (
	"bytes"
	"strings"
	"testing"

	"github.com/mr-tron/base58"
	oidtest "github.com/nspcc-dev/neofs-sdk-go/object/id/test"
	"github.com/stretchr/testify/require"
)

func TestParseAccessKeyID(t *testing.T) {
	contractID := []byte{0, 0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	contractAccessKeyID, err := EncodeContractAccessKeyID(contractID)
	require.NoError(t, err)
	legacyAddress := oidtest.Address()
	legacyAccessKeyID := strings.ReplaceAll(legacyAddress.String(), "/", "0")

	for _, tc := range []struct {
		name          string
		value         string
		contractBased bool
	}{
		{
			name:          "contract",
			value:         contractAccessKeyID,
			contractBased: true,
		},
		{
			name:  "legacy",
			value: legacyAccessKeyID,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := ParseAccessKeyID(tc.value)
			require.NoError(t, err)
			require.Equal(t, tc.contractBased, id.IsContractBased())

			if tc.contractBased {
				got, ok := id.ContractID()
				require.True(t, ok)
				require.Equal(t, contractID, got)

				got[0]++
				got, ok = id.ContractID()
				require.True(t, ok)
				require.Equal(t, contractID, got)

				_, ok = id.LegacyAddress()
				require.False(t, ok)
			} else {
				got, ok := id.LegacyAddress()
				require.True(t, ok)
				require.Equal(t, legacyAddress, got)

				_, ok = id.ContractID()
				require.False(t, ok)
			}
		})
	}
}

func TestParseAccessKeyIDContractDecodedLength(t *testing.T) {
	for _, tc := range []struct {
		name       string
		contractID []byte
	}{
		{
			name:       "leading zero bytes",
			contractID: make([]byte, ContractAccessBoxIDSize),
		},
		{
			name:       "largest value",
			contractID: bytes.Repeat([]byte{0xff}, ContractAccessBoxIDSize),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, err := EncodeContractAccessKeyID(tc.contractID)
			require.NoError(t, err)

			id, err := ParseAccessKeyID(value)
			require.NoError(t, err)
			require.True(t, id.IsContractBased())
			got, ok := id.ContractID()
			require.True(t, ok)
			require.Equal(t, tc.contractID, got)
		})
	}
}

func TestEncodeContractAccessKeyID(t *testing.T) {
	_, err := EncodeContractAccessKeyID(make([]byte, ContractAccessBoxIDSize-1))
	require.ErrorIs(t, err, ErrInvalidAccessKeyID)
}

func TestNewLegacyAccessKeyID(t *testing.T) {
	address := oidtest.Address()
	id := NewLegacyAccessKeyID(address)

	require.False(t, id.IsContractBased())
	got, ok := id.LegacyAddress()
	require.True(t, ok)
	require.Equal(t, address, got)
	_, ok = id.ContractID()
	require.False(t, ok)
}

func TestParseAccessKeyIDInvalid(t *testing.T) {
	legacyAccessKeyID := strings.ReplaceAll(oidtest.Address().String(), "/", "0")
	shortContractID := base58.Encode(make([]byte, ContractAccessBoxIDSize-1))
	longContractID := base58.Encode(bytes.Repeat([]byte{0xff}, ContractAccessBoxIDSize+1))
	invalidLegacyAccessKeyID := strings.Repeat("a", 24) + "0" + strings.Repeat("b", 24)

	for _, tc := range []struct {
		name        string
		value       string
		errContains string
	}{
		{name: "empty", value: ""},
		{name: "invalid Base58", value: "O"},
		{
			name:        "short raw Base58 contract ID",
			value:       shortContractID,
			errContains: "ID length",
		},
		{
			name:        "long raw Base58 contract ID does not route to legacy",
			value:       longContractID,
			errContains: "contract ID length",
		},
		{name: "multiple legacy separators", value: legacyAccessKeyID + "0"},
		{name: "invalid legacy address", value: invalidLegacyAccessKeyID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := ParseAccessKeyID(tc.value)
			require.ErrorIs(t, err, ErrInvalidAccessKeyID)
			require.False(t, id.IsContractBased())
			_, ok := id.LegacyAddress()
			require.False(t, ok)
			_, ok = id.ContractID()
			require.False(t, ok)
			if tc.errContains != "" {
				require.ErrorContains(t, err, tc.errContains)
			}
		})
	}
}
