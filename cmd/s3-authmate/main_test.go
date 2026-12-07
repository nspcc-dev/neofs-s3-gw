package main

import (
	"flag"
	"strings"
	"testing"
	"time"

	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neofs-s3-gw/authmate"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	cid "github.com/nspcc-dev/neofs-sdk-go/container/id"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v2"
)

func TestValidateIssueSecretFlags(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags map[string]string
		want  string
	}{
		{
			name: "legacy issuance",
			flags: map[string]string{
				"peer": "localhost:8080",
			},
		},
		{
			name: "legacy issuance allows container settings",
			flags: map[string]string{
				"peer":                       "localhost:8080",
				"container-id":               "container",
				"container-friendly-name":    "friendly",
				"container-placement-policy": "REP 1",
				"container-policy":           "{}",
				"pool-dial-timeout":          "1s",
				"pool-healthcheck-timeout":   "1s",
				"pool-rebalance-interval":    "1s",
				"pool-stream-timeout":        "1s",
				"internal-slicer":            "true",
			},
		},
		{
			name: "legacy issuance needs peer",
			want: "--peer is required",
		},
		{
			name: "legacy issuance rejects RPC endpoint",
			flags: map[string]string{
				"peer":         "localhost:8080",
				"rpc-endpoint": "http://localhost:30333",
			},
			want: "--rpc-endpoint can only be used with --contract-access-box",
		},
		{
			name: "legacy issuance rejects namespace",
			flags: map[string]string{
				"peer":      "localhost:8080",
				"namespace": "tenant",
			},
			want: "--namespace can only be used with --contract-access-box",
		},
		{
			name: "contract issuance",
			flags: map[string]string{
				"contract-access-box": "true",
				"rpc-endpoint":        "http://localhost:30333",
			},
		},
		{
			name: "contract issuance needs RPC endpoint",
			flags: map[string]string{
				"contract-access-box": "true",
			},
			want: "--rpc-endpoint is required with --contract-access-box",
		},
		{
			name: "contract issuance rejects legacy storage options",
			flags: map[string]string{
				"contract-access-box":        "true",
				"rpc-endpoint":               "http://localhost:30333",
				"peer":                       "localhost:8080",
				"container-id":               "container",
				"container-friendly-name":    "friendly",
				"container-placement-policy": "REP 1",
				"container-policy":           "{}",
				"pool-dial-timeout":          "1s",
				"pool-healthcheck-timeout":   "1s",
				"pool-rebalance-interval":    "1s",
				"pool-stream-timeout":        "1s",
				"internal-slicer":            "true",
			},
			want: "cannot be used with --contract-access-box",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateIssueSecretFlags(issueSecretTestContext(t, tc.flags))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func issueSecretTestContext(t *testing.T, values map[string]string) *cli.Context {
	t.Helper()

	fs := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
	fs.String("peer", "", "")
	fs.Bool("contract-access-box", false, "")
	fs.String("rpc-endpoint", "", "")
	fs.String("namespace", "", "")
	fs.String("container-id", "", "")
	fs.String("container-friendly-name", "", "")
	fs.String("container-placement-policy", "REP 2 IN X CBF 3 SELECT 2 FROM * AS X", "")
	fs.String("container-policy", "", "")
	fs.Duration("pool-dial-timeout", poolDialTimeout, "")
	fs.Duration("pool-healthcheck-timeout", poolHealthcheckTimeout, "")
	fs.Duration("pool-rebalance-interval", poolRebalanceInterval, "")
	fs.Duration("pool-stream-timeout", poolStreamTimeout, "")
	fs.Bool("internal-slicer", false, "")

	for name, value := range values {
		require.NoError(t, fs.Set(name, value))
	}

	return cli.NewContext(nil, fs, nil)
}

func TestValidateIssueSecretLifetime(t *testing.T) {
	require.NoError(t, validateIssueSecretLifetime(minContractAccessBoxLifetime))
	require.ErrorContains(t,
		validateIssueSecretLifetime(minContractAccessBoxLifetime-time.Nanosecond),
		"must be at least "+minContractAccessBoxLifetime.String(),
	)
	require.ErrorContains(t,
		validateIssueSecretLifetime(maxContractAccessBoxLifetime+time.Nanosecond),
		"exceeds "+maxContractAccessBoxLifetime.String(),
	)
}

func TestValidateContractIssueSecretOptions(t *testing.T) {
	validKeys := newContractGatewayPublicKeys(t, 1)

	require.NoError(t, validateContractIssueSecretOptions(validKeys, minContractAccessBoxLifetime, false, "namespace"))
	require.NoError(t, validateContractIssueSecretOptions(
		newContractGatewayPublicKeys(t, maxContractAccessBoxGatewayKeys),
		minContractAccessBoxLifetime,
		false,
		"namespace",
	))

	for _, tc := range []struct {
		name      string
		keys      keys.PublicKeys
		lifetime  time.Duration
		skip      bool
		namespace string
		want      string
	}{
		{
			name:      "duplicate public keys",
			keys:      keys.PublicKeys{validKeys[0], validKeys[0]},
			lifetime:  minContractAccessBoxLifetime,
			namespace: "namespace",
			want:      "unique",
		},
		{
			name:      "too many public keys",
			keys:      append(newContractGatewayPublicKeys(t, maxContractAccessBoxGatewayKeys), validKeys[0]),
			lifetime:  minContractAccessBoxLifetime,
			namespace: "namespace",
			want:      "too many",
		},
		{
			name:      "skipped rules",
			keys:      validKeys,
			lifetime:  minContractAccessBoxLifetime,
			skip:      true,
			namespace: "namespace",
			want:      "cannot be skipped",
		},
		{
			name:      "invalid namespace",
			keys:      validKeys,
			lifetime:  minContractAccessBoxLifetime,
			namespace: string([]byte{0xff}),
			want:      "UTF-8",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateContractIssueSecretOptions(tc.keys, tc.lifetime, tc.skip, tc.namespace)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func newContractGatewayPublicKeys(t *testing.T, count int) keys.PublicKeys {
	t.Helper()

	publicKeys := make(keys.PublicKeys, count)
	for i := range publicKeys {
		privateKey, err := keys.NewPrivateKey()
		require.NoError(t, err)
		publicKeys[i] = privateKey.PublicKey()
	}

	return publicKeys
}

func TestIssueSecretFlags(t *testing.T) {
	command := issueSecret()
	flags := make(map[string]cli.Flag)
	for _, f := range command.Flags {
		for _, name := range f.Names() {
			flags[name] = f
		}
	}

	peer, ok := flags["peer"].(*cli.StringFlag)
	require.True(t, ok)
	require.False(t, peer.Required)

	rpc, ok := flags["rpc-endpoint"].(*cli.StringFlag)
	require.True(t, ok)
	require.False(t, rpc.Required)

	contractAccessBox, ok := flags["contract-access-box"].(*cli.BoolFlag)
	require.True(t, ok)
	require.Contains(t, contractAccessBox.Usage, "accessbox.neofs")

	_, ok = flags["namespace"]
	require.True(t, ok)

	lifetime, ok := flags["lifetime"].(*cli.DurationFlag)
	require.True(t, ok)
	require.Contains(t, lifetime.Usage, "ceil rounded")

	for _, name := range []string{
		"container-id",
		"container-friendly-name",
		"container-placement-policy",
		"container-policy",
		"pool-dial-timeout",
		"pool-healthcheck-timeout",
		"pool-rebalance-interval",
		"pool-stream-timeout",
		"internal-slicer",
	} {
		_, ok := flags[name]
		require.Truef(t, ok, "missing legacy flag %s", name)
	}
}

func TestObtainSecretContractFlags(t *testing.T) {
	command := obtainSecret()
	flags := make(map[string]cli.Flag)
	for _, f := range command.Flags {
		for _, name := range f.Names() {
			flags[name] = f
		}
	}

	for _, name := range []string{"wallet", "peer"} {
		flag, ok := flags[name].(*cli.StringFlag)
		require.Truef(t, ok, "missing %s flag", name)
		require.Falsef(t, flag.Required, "%s must be optional for contract access keys", name)
		require.Contains(t, flag.Usage, "legacy object-backed")
	}

	gateWallet, ok := flags["gate-wallet"].(*cli.StringFlag)
	require.True(t, ok)
	require.True(t, gateWallet.Required)
}

func TestValidateObtainSecretLegacyOptions(t *testing.T) {
	contractID, err := accessbox.ParseAccessKeyID(strings.Repeat("1", 16))
	require.NoError(t, err)

	legacyID := accessbox.NewLegacyAccessKeyID(oid.Address{})

	for _, tc := range []struct {
		name       string
		accessKey  accessbox.AccessKeyID
		walletPath string
		peer       string
		want       string
	}{
		{
			name:      "contract access key does not need legacy options",
			accessKey: contractID,
		},
		{
			name:      "legacy access key misses both options",
			accessKey: legacyID,
			want:      "--wallet and --peer are required",
		},
		{
			name:       "legacy access key misses peer",
			accessKey:  legacyID,
			walletPath: "wallet.json",
			want:       "--peer is required",
		},
		{
			name:       "legacy access key has required options",
			accessKey:  legacyID,
			walletPath: "wallet.json",
			peer:       "localhost:8080",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateObtainSecretLegacyOptions(tc.accessKey, tc.walletPath, tc.peer)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestObtainSecretParsesRawLegacyAddress(t *testing.T) {
	addr := oid.NewAddress(cid.ID{4}, oid.ID{5})

	accessKeyID, err := authmate.ParseSecretAddress(addr.EncodeToString())
	require.NoError(t, err)
	require.False(t, accessKeyID.IsContractBased())
	require.NoError(t, validateObtainSecretLegacyOptions(accessKeyID, "wallet.json", "localhost:8080"))
}
