package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neofs-s3-gw/api"
	"github.com/nspcc-dev/neofs-s3-gw/api/handler"
	"github.com/nspcc-dev/neofs-s3-gw/api/resolver"
	"github.com/nspcc-dev/neofs-s3-gw/authmate"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	"github.com/nspcc-dev/neofs-s3-gw/internal/neofs"
	"github.com/nspcc-dev/neofs-s3-gw/internal/version"
	"github.com/nspcc-dev/neofs-s3-gw/internal/wallet"
	"github.com/nspcc-dev/neofs-sdk-go/client"
	cid "github.com/nspcc-dev/neofs-sdk-go/container/id"
	"github.com/nspcc-dev/neofs-sdk-go/pool"
	"github.com/nspcc-dev/neofs-sdk-go/user"
	"github.com/spf13/viper"
	"github.com/urfave/cli/v2"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	poolDialTimeout        = 5 * time.Second
	poolHealthcheckTimeout = 5 * time.Second
	poolRebalanceInterval  = 30 * time.Second
	poolStreamTimeout      = 10 * time.Second

	// maxContractAccessBoxGatewayKeys is the Access Box contract limit: each
	// gateway public key is stored as one entry.
	maxContractAccessBoxGatewayKeys = 100
	// minContractAccessBoxLifetime leaves one minute of usable lifetime after
	// the 30-second session-token clock-skew adjustment.
	minContractAccessBoxLifetime = 30*time.Second + time.Minute
	maxContractAccessBoxLifetime = 365 * 24 * time.Hour

	// a month.
	defaultLifetime = 30 * 24 * time.Hour
)

type PoolConfig struct {
	Key                *ecdsa.PrivateKey
	Address            string
	DialTimeout        time.Duration
	HealthcheckTimeout time.Duration
	StreamTimeout      time.Duration
	RebalanceInterval  time.Duration
}

var (
	walletPathFlag           string
	accountAddressFlag       string
	peerAddressFlag          string
	rpcAddressFlag           string
	gateWalletPathFlag       string
	gateAccountAddressFlag   string
	accessKeyIDFlag          string
	containerIDFlag          string
	containerFriendlyName    string
	containerPlacementPolicy string
	gatesPublicKeysFlag      cli.StringSlice
	logEnabledFlag           bool
	logDebugEnabledFlag      bool
	sessionTokenFlag         string
	lifetimeFlag             time.Duration
	containerPolicies        string
	awcCliCredFile           string
	timeoutFlag              time.Duration
	slicerEnabledFlag        bool
	applyFlag                bool
	namespaceFlag            string

	// pool timeouts flag.
	poolDialTimeoutFlag        time.Duration
	poolHealthcheckTimeoutFlag time.Duration
	poolRebalanceIntervalFlag  time.Duration
	poolStreamTimeoutFlag      time.Duration
)

const (
	envWalletPassphrase     = "wallet.passphrase"
	envWalletGatePassphrase = "wallet.gate.passphrase"
)

var zapConfig = zap.Config{
	Development: true,
	Encoding:    "console",
	Level:       zap.NewAtomicLevelAt(zapcore.FatalLevel),
	OutputPaths: []string{"stdout"},
	EncoderConfig: zapcore.EncoderConfig{
		MessageKey:   "message",
		LevelKey:     "level",
		EncodeLevel:  zapcore.CapitalLevelEncoder,
		TimeKey:      "time",
		EncodeTime:   zapcore.ISO8601TimeEncoder,
		CallerKey:    "caller",
		EncodeCaller: zapcore.ShortCallerEncoder,
	},
}

func prepare() (context.Context, *zap.Logger) {
	var (
		err    error
		log    = zap.NewNop()
		ctx, _ = signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	)

	if !logEnabledFlag {
		return ctx, log
	} else if logDebugEnabledFlag {
		zapConfig.Level = zap.NewAtomicLevelAt(zapcore.DebugLevel)
	}

	if log, err = zapConfig.Build(); err != nil {
		panic(fmt.Errorf("create logger: %w", err))
	}

	return ctx, log
}

func main() {
	app := &cli.App{
		Name:     "NeoFS S3 Authmate",
		Usage:    "Helps manage delegated access via gates to data stored in NeoFS network",
		Version:  version.Version,
		Flags:    appFlags(),
		Commands: appCommands(),
	}
	cli.VersionPrinter = func(c *cli.Context) {
		fmt.Printf("%s\nVersion: %s\nGoVersion: %s\n", c.App.Name, c.App.Version, runtime.Version())
	}

	viper.AutomaticEnv()
	viper.SetEnvPrefix("AUTHMATE")
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	viper.AllowEmptyEnv(true)

	if err := app.Run(os.Args); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "error: %s\n", err)
		os.Exit(100)
	}
}

func appFlags() []cli.Flag {
	return []cli.Flag{
		&cli.BoolFlag{
			Name:        "with-log",
			Usage:       "Enable logger",
			Destination: &logEnabledFlag,
		},
		&cli.BoolFlag{
			Name:        "debug",
			Usage:       "Enable debug logger level",
			Destination: &logDebugEnabledFlag,
		},
		&cli.DurationFlag{
			Name: "timeout",
			Usage: "timeout of processing of the command, for example 2m " +
				"(note: max time unit is an hour so to set a day you should use 24h)",
			Destination: &timeoutFlag,
			Value:       1 * time.Minute,
		},
	}
}

func appCommands() []*cli.Command {
	return []*cli.Command{
		issueSecret(),
		obtainSecret(),
		resetBucketEACL(),
	}
}

func issueSecret() *cli.Command {
	return &cli.Command{
		Name:  "issue-secret",
		Usage: "Issue a secret in NeoFS network",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "wallet",
				Value:       "",
				Usage:       "path to the wallet",
				Required:    true,
				Destination: &walletPathFlag,
			},
			&cli.StringFlag{
				Name:        "address",
				Value:       "",
				Usage:       "address of wallet account",
				Required:    false,
				Destination: &accountAddressFlag,
			},
			&cli.StringFlag{
				Name:        "peer",
				Value:       "",
				Usage:       "address of a neofs peer to connect to",
				Required:    false,
				Destination: &peerAddressFlag,
			},
			&cli.BoolFlag{
				Name:  "contract-access-box",
				Usage: "store the access box in accessbox.neofs instead of a NeoFS auth container",
			},
			&cli.StringFlag{
				Name:        "rpc-endpoint",
				Value:       "",
				Usage:       "address of an FS-chain RPC endpoint used with --contract-access-box, for example https://localhost:30333",
				Required:    false,
				Destination: &rpcAddressFlag,
			},
			&cli.StringSliceFlag{
				Name:        "gate-public-key",
				Usage:       "public 256r1 key of a gate (use flags repeatedly for multiple gates)",
				Required:    true,
				Destination: &gatesPublicKeysFlag,
			},
			&cli.StringFlag{
				Name:        "container-id",
				Usage:       "auth container id to put the secret into",
				Required:    false,
				Destination: &containerIDFlag,
			},
			&cli.StringFlag{
				Name:        "container-friendly-name",
				Usage:       "friendly name of auth container to put the secret into",
				Required:    false,
				Destination: &containerFriendlyName,
			},
			&cli.StringFlag{
				Name:        "container-placement-policy",
				Usage:       "placement policy of auth container to put the secret into",
				Required:    false,
				Destination: &containerPlacementPolicy,
				Value:       "REP 2 IN X CBF 3 SELECT 2 FROM * AS X",
			},
			&cli.StringFlag{
				Name:        "session-tokens",
				Usage:       "create session tokens with given rules",
				Required:    false,
				Destination: &sessionTokenFlag,
				Value:       "",
			},
			&cli.StringFlag{
				Name:        "namespace",
				Usage:       "namespace for bucket name resolution when using --contract-access-box",
				Required:    false,
				Destination: &namespaceFlag,
			},
			&cli.DurationFlag{
				Name: "lifetime",
				Usage: `Lifetime of tokens. For example 50h30m (note: max time unit is an hour so to set a day you should use 24h).
It will be ceil rounded to the nearest amount of epoch.`,
				Required:    false,
				Destination: &lifetimeFlag,
				Value:       defaultLifetime,
			},
			&cli.StringFlag{
				Name:        "container-policy",
				Usage:       "mapping AWS storage class to NeoFS storage policy as plain json string or path to json file",
				Required:    false,
				Destination: &containerPolicies,
			},
			&cli.StringFlag{
				Name:        "aws-cli-credentials",
				Usage:       "path to the aws cli credential file",
				Required:    false,
				Destination: &awcCliCredFile,
			},
			&cli.DurationFlag{
				Name:        "pool-dial-timeout",
				Usage:       `Timeout for connection to the node in pool to be established`,
				Required:    false,
				Destination: &poolDialTimeoutFlag,
				Value:       poolDialTimeout,
			},
			&cli.DurationFlag{
				Name:        "pool-healthcheck-timeout",
				Usage:       `Timeout for request to node to decide if it is alive`,
				Required:    false,
				Destination: &poolHealthcheckTimeoutFlag,
				Value:       poolHealthcheckTimeout,
			},
			&cli.DurationFlag{
				Name:        "pool-rebalance-interval",
				Usage:       `Interval for updating nodes health status`,
				Required:    false,
				Destination: &poolRebalanceIntervalFlag,
				Value:       poolRebalanceInterval,
			},
			&cli.DurationFlag{
				Name:        "pool-stream-timeout",
				Usage:       `Timeout for individual operation in streaming RPC`,
				Required:    false,
				Destination: &poolStreamTimeoutFlag,
				Value:       poolStreamTimeout,
			},
			&cli.BoolFlag{
				Name:        "internal-slicer",
				Usage:       "Enable slicer for object uploading",
				Destination: &slicerEnabledFlag,
			},
		},
		Action: func(c *cli.Context) error {
			if err := validateIssueSecretFlags(c); err != nil {
				return err
			}
			useAccessBoxContract := c.Bool("contract-access-box")

			ctx, log := prepare()

			password := wallet.GetPassword(viper.GetViper(), envWalletPassphrase)
			key, err := wallet.GetKeyFromPath(walletPathFlag, accountAddressFlag, password)
			if err != nil {
				return cli.Exit(fmt.Sprintf("failed to load neofs private key: %s", err), 1)
			}

			var agent *authmate.Agent
			var containerID cid.ID
			var policies authmate.ContainerPolicies
			var cancel context.CancelFunc

			if useAccessBoxContract {
				agent = authmate.New(log, nil)
			} else {
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()

				poolCfg := PoolConfig{
					Key:                &key.PrivateKey,
					Address:            peerAddressFlag,
					DialTimeout:        poolDialTimeoutFlag,
					HealthcheckTimeout: poolHealthcheckTimeoutFlag,
					StreamTimeout:      poolStreamTimeoutFlag,
					RebalanceInterval:  poolRebalanceIntervalFlag,
				}

				// authmate doesn't require anonKey for work, but let's create random one.
				anonKey, err := keys.NewPrivateKey()
				if err != nil {
					log.Fatal("issueSecret: couldn't generate random key", zap.Error(err))
				}
				anonSigner := user.NewAutoIDSignerRFC6979(anonKey.PrivateKey)

				neoFS, err := createNeoFS(ctx, log, poolCfg, anonSigner, slicerEnabledFlag)
				if err != nil {
					return cli.Exit(fmt.Sprintf("failed to create NeoFS component: %s", err), 2)
				}
				agent = authmate.New(log, neoFS)

				if len(containerIDFlag) > 0 {
					if err = containerID.DecodeString(containerIDFlag); err != nil {
						return cli.Exit(fmt.Sprintf("failed to parse auth container id: %s", err), 3)
					}
				}
			}

			gatesPublicKeys, err := keys.NewPublicKeysFromStrings(gatesPublicKeysFlag.Value())
			if err != nil {
				return cli.Exit(fmt.Sprintf("failed to load gate's public key: %s", err), 4)
			}

			if !useAccessBoxContract && lifetimeFlag <= 0 {
				return cli.Exit(fmt.Sprintf("lifetime must be greater 0, current value: %d", lifetimeFlag), 5)
			}
			if !useAccessBoxContract {
				policies, err = parsePolicies(containerPolicies)
				if err != nil {
					return cli.Exit(fmt.Sprintf("couldn't parse container policy: %s", err.Error()), 6)
				}
			}

			sessionRules, skipSessionRules, err := getSessionRules(sessionTokenFlag)
			if err != nil {
				return cli.Exit(fmt.Sprintf("couldn't parse 'session-tokens' flag: %s", err.Error()), 8)
			}
			if useAccessBoxContract {
				if err = validateContractIssueSecretOptions(gatesPublicKeys, lifetimeFlag, skipSessionRules, namespaceFlag); err != nil {
					return cli.Exit(err.Error(), 5)
				}
			}

			issueSecretOptions := &authmate.IssueSecretOptions{
				NeoFSKey:              key,
				GatesPublicKeys:       gatesPublicKeys,
				SessionTokenRules:     sessionRules,
				SkipSessionRules:      skipSessionRules,
				Lifetime:              lifetimeFlag,
				AwsCliCredentialsFile: awcCliCredFile,
				UseAccessBoxContract:  useAccessBoxContract,
			}
			if useAccessBoxContract {
				issueSecretOptions.Namespace = namespaceFlag
				issueSecretOptions.RPCHTTPEndpoints = []string{rpcAddressFlag}
			} else {
				issueSecretOptions.Container = authmate.ContainerOptions{
					ID:              containerID,
					FriendlyName:    containerFriendlyName,
					PlacementPolicy: containerPlacementPolicy,
				}
				issueSecretOptions.ContainerPolicies = policies
			}

			var tcancel context.CancelFunc
			ctx, tcancel = context.WithTimeout(ctx, timeoutFlag)
			defer tcancel()

			if err = agent.IssueSecret(ctx, os.Stdout, issueSecretOptions); err != nil {
				return cli.Exit(fmt.Sprintf("failed to issue secret: %s", err), 7)
			}
			return nil
		},
	}
}

func validateIssueSecretLifetime(lifetime time.Duration) error {
	if lifetime < minContractAccessBoxLifetime {
		return fmt.Errorf("lifetime must be at least %s, current value: %s", minContractAccessBoxLifetime, lifetime)
	}
	if lifetime > maxContractAccessBoxLifetime {
		return fmt.Errorf("lifetime exceeds %s, current value: %s", maxContractAccessBoxLifetime, lifetime)
	}

	return nil
}

func validateContractIssueSecretOptions(publicKeys keys.PublicKeys, lifetime time.Duration, skipSessionRules bool, namespace string) error {
	if len(publicKeys) == 0 {
		return fmt.Errorf("at least one gateway public key is required")
	}
	if len(publicKeys) > maxContractAccessBoxGatewayKeys {
		return fmt.Errorf("too many gateway public keys: maximum is %d", maxContractAccessBoxGatewayKeys)
	}
	if len(publicKeys.Unique()) != len(publicKeys) {
		return fmt.Errorf("gateway public keys must be unique")
	}
	if err := validateIssueSecretLifetime(lifetime); err != nil {
		return err
	}
	if skipSessionRules {
		return fmt.Errorf("session token rules cannot be skipped for contract access boxes")
	}
	if !utf8.ValidString(namespace) {
		return fmt.Errorf("namespace is not valid UTF-8")
	}

	return nil
}

func validateIssueSecretFlags(c *cli.Context) error {
	if c.Bool("contract-access-box") {
		if c.String("rpc-endpoint") == "" {
			return fmt.Errorf("--rpc-endpoint is required with --contract-access-box")
		}

		return rejectIssueSecretFlags(c, []string{
			"peer",
			"container-id",
			"container-friendly-name",
			"container-placement-policy",
			"container-policy",
			"pool-dial-timeout",
			"pool-healthcheck-timeout",
			"pool-rebalance-interval",
			"pool-stream-timeout",
			"internal-slicer",
		}, "cannot be used with --contract-access-box")
	}

	if err := rejectIssueSecretFlags(c, []string{"rpc-endpoint", "namespace"}, "can only be used with --contract-access-box"); err != nil {
		return err
	}

	if c.String("peer") == "" {
		return fmt.Errorf("--peer is required unless --contract-access-box is set")
	}

	return nil
}

func rejectIssueSecretFlags(c *cli.Context, names []string, message string) error {
	var used []string
	for _, name := range names {
		if c.IsSet(name) {
			used = append(used, "--"+name)
		}
	}
	if len(used) == 0 {
		return nil
	}

	return fmt.Errorf("%s %s", strings.Join(used, ", "), message)
}

func parsePolicies(val string) (authmate.ContainerPolicies, error) {
	if val == "" {
		return nil, nil
	}

	var (
		data = []byte(val)
		err  error
	)

	if !json.Valid(data) {
		if data, err = os.ReadFile(val); err != nil {
			return nil, fmt.Errorf("coudln't read json file or provided json is invalid")
		}
	}

	var policies authmate.ContainerPolicies
	if err = json.Unmarshal(data, &policies); err != nil {
		return nil, fmt.Errorf("unmarshal policies: %w", err)
	}
	if _, ok := policies[api.DefaultLocationConstraint]; ok {
		return nil, fmt.Errorf("config overrides %s location constraint", api.DefaultLocationConstraint)
	}

	return policies, nil
}

func getJSONRules(val string) ([]byte, error) {
	if val == "" {
		return nil, nil
	}
	data := []byte(val)
	if json.Valid(data) {
		return data, nil
	}

	if data, err := os.ReadFile(val); err == nil {
		if json.Valid(data) {
			return data, nil
		}
	}

	return nil, fmt.Errorf("coudln't read json file or provided json is invalid")
}

// getSessionRules reads json session rules.
// It returns true if rules must be skipped.
func getSessionRules(r string) ([]byte, bool, error) {
	data, err := getJSONRules(r)
	return data, false, err
}

func obtainSecret() *cli.Command {
	command := &cli.Command{
		Name:  "obtain-secret",
		Usage: "Obtain an S3 secret from an access box",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "wallet",
				Value:       "",
				Usage:       "path to the NeoFS wallet (required for legacy object-backed access keys)",
				Required:    false,
				Destination: &walletPathFlag,
			},
			&cli.StringFlag{
				Name:        "address",
				Value:       "",
				Usage:       "address of the NeoFS wallet account (used for legacy object-backed access keys)",
				Required:    false,
				Destination: &accountAddressFlag,
			},
			&cli.StringFlag{
				Name:        "peer",
				Value:       "",
				Usage:       "address of NeoFS peer to connect to (required for legacy object-backed access keys)",
				Required:    false,
				Destination: &peerAddressFlag,
			},
			&cli.StringFlag{
				Name:        "rpc-endpoint",
				Value:       "",
				Usage:       "address of FS-chain RPC endpoint to connect to, for example https://localhost:30333",
				Required:    true,
				Destination: &rpcAddressFlag,
			},
			&cli.StringFlag{
				Name:        "gate-wallet",
				Value:       "",
				Usage:       "path to the wallet",
				Required:    true,
				Destination: &gateWalletPathFlag,
			},
			&cli.StringFlag{
				Name:        "gate-address",
				Value:       "",
				Usage:       "address of wallet account",
				Required:    false,
				Destination: &gateAccountAddressFlag,
			},
			&cli.StringFlag{
				Name:        "access-key-id",
				Usage:       "access key id for s3",
				Required:    true,
				Destination: &accessKeyIDFlag,
			},
			&cli.DurationFlag{
				Name:        "pool-dial-timeout",
				Usage:       `Timeout for connection to a NeoFS node in the legacy access-box pool to be established`,
				Required:    false,
				Destination: &poolDialTimeoutFlag,
				Value:       poolDialTimeout,
			},
			&cli.DurationFlag{
				Name:        "pool-healthcheck-timeout",
				Usage:       `Timeout for request to a NeoFS node in the legacy access-box pool to decide if it is alive`,
				Required:    false,
				Destination: &poolHealthcheckTimeoutFlag,
				Value:       poolHealthcheckTimeout,
			},
			&cli.DurationFlag{
				Name:        "pool-rebalance-interval",
				Usage:       `Interval for updating nodes health status in the legacy access-box pool`,
				Required:    false,
				Destination: &poolRebalanceIntervalFlag,
				Value:       poolRebalanceInterval,
			},
			&cli.DurationFlag{
				Name:        "pool-stream-timeout",
				Usage:       `Timeout for an individual operation in the legacy access-box pool`,
				Required:    false,
				Destination: &poolStreamTimeoutFlag,
				Value:       poolStreamTimeout,
			},
		},
		Action: func(_ *cli.Context) error {
			accessKeyID, err := authmate.ParseSecretAddress(accessKeyIDFlag)
			if err != nil {
				return cli.Exit(fmt.Sprintf("invalid access key ID: %s", err), 1)
			}
			if err = validateObtainSecretLegacyOptions(accessKeyID, walletPathFlag, peerAddressFlag); err != nil {
				return cli.Exit(err.Error(), 1)
			}

			ctx, log := prepare()

			ctx, cancel := context.WithCancel(ctx)
			defer cancel()

			var neoFS authmate.NeoFS
			if !accessKeyID.IsContractBased() {
				password := wallet.GetPassword(viper.GetViper(), envWalletPassphrase)
				key, err := wallet.GetKeyFromPath(walletPathFlag, accountAddressFlag, password)
				if err != nil {
					return cli.Exit(fmt.Sprintf("failed to load neofs private key: %s", err), 1)
				}

				poolCfg := PoolConfig{
					Key:                &key.PrivateKey,
					Address:            peerAddressFlag,
					DialTimeout:        poolDialTimeoutFlag,
					HealthcheckTimeout: poolHealthcheckTimeoutFlag,
					StreamTimeout:      poolStreamTimeoutFlag,
					RebalanceInterval:  poolRebalanceIntervalFlag,
				}

				// authmate doesn't require anonKey for work, but let's create random one.
				anonKey, err := keys.NewPrivateKey()
				if err != nil {
					log.Fatal("obtainSecret: couldn't generate random key", zap.Error(err))
				}
				anonSigner := user.NewAutoIDSignerRFC6979(anonKey.PrivateKey)

				neoFS, err = createNeoFS(ctx, log, poolCfg, anonSigner, slicerEnabledFlag)
				if err != nil {
					return cli.Exit(fmt.Sprintf("failed to create NeoFS component: %s", err), 2)
				}
			}

			agent := authmate.New(log, neoFS)

			password := wallet.GetPassword(viper.GetViper(), envWalletGatePassphrase)
			gateCreds, err := wallet.GetKeyFromPath(gateWalletPathFlag, gateAccountAddressFlag, password)
			if err != nil {
				return cli.Exit(fmt.Sprintf("failed to create owner's private key: %s", err), 4)
			}

			obtainSecretOptions := &authmate.ObtainSecretOptions{
				SecretAddress:    accessKeyIDFlag,
				GatePrivateKey:   gateCreds,
				RPCHTTPEndpoints: []string{rpcAddressFlag},
			}

			var tcancel context.CancelFunc
			ctx, tcancel = context.WithTimeout(ctx, timeoutFlag)
			defer tcancel()

			or, err := agent.ObtainSecret(ctx, obtainSecretOptions)
			if err != nil {
				return cli.Exit(fmt.Sprintf("failed to obtain secret: %s", err), 5)
			}

			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(or)
		},
	}
	return command
}

func validateObtainSecretLegacyOptions(accessKeyID accessbox.AccessKeyID, walletPath, peerAddress string) error {
	if accessKeyID.IsContractBased() {
		return nil
	}

	var missing []string
	if walletPath == "" {
		missing = append(missing, "--wallet")
	}
	if peerAddress == "" {
		missing = append(missing, "--peer")
	}
	if len(missing) == 0 {
		return nil
	}

	if len(missing) == 1 {
		return fmt.Errorf("%s is required for a legacy object-backed access key", missing[0])
	}

	return fmt.Errorf("%s are required for a legacy object-backed access key", strings.Join(missing, " and "))
}

func createNeoFS(ctx context.Context, log *zap.Logger, cfg PoolConfig, anonSigner user.Signer, isSlicerEnabled bool) (authmate.NeoFS, error) {
	log.Debug("prepare connection pool")

	signer := user.NewAutoIDSignerRFC6979(*cfg.Key)

	var prm pool.InitParameters
	prm.SetSigner(signer)
	prm.SetNodeDialTimeout(cfg.DialTimeout)
	prm.SetHealthcheckTimeout(cfg.HealthcheckTimeout)
	prm.SetNodeStreamTimeout(cfg.StreamTimeout)
	prm.SetClientRebalanceInterval(cfg.RebalanceInterval)
	prm.AddNode(pool.NewNodeParam(1, cfg.Address, 1))

	p, err := pool.NewPool(prm)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}

	if err = p.Dial(ctx); err != nil {
		return nil, fmt.Errorf("dial pool: %w", err)
	}

	ni, err := p.NetworkInfo(ctx, client.PrmNetworkInfo{})
	if err != nil {
		return nil, fmt.Errorf("networkInfo: %w", err)
	}

	neofsCfg := neofs.Config{
		MaxObjectSize:   int64(ni.MaxObjectSize()),
		IsSlicerEnabled: isSlicerEnabled,
	}

	neoFS := neofs.NewNeoFS(p, signer, anonSigner, neofsCfg, ni)

	return neofs.NewAuthmateNeoFS(neoFS), nil
}

func resetBucketEACL() *cli.Command {
	command := &cli.Command{
		Name:  "reset-bucket-acl",
		Usage: "Reset bucket ACL to default state",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "access-key-id",
				Usage:       "access key id for s3",
				Required:    true,
				Destination: &accessKeyIDFlag,
			},
			&cli.StringFlag{
				Name:        "gate-wallet",
				Value:       "",
				Usage:       "path to the gate wallet",
				Required:    true,
				Destination: &gateWalletPathFlag,
			},
			&cli.StringFlag{
				Name:        "peer",
				Value:       "",
				Usage:       "address of neofs peer to connect to. localhost:8080 (without schema)",
				Required:    true,
				Destination: &peerAddressFlag,
			},
			&cli.StringFlag{
				Name:        "rpc-endpoint",
				Value:       "",
				Usage:       "address of FS-chain RPC endpoint to connect to, for example https://localhost:30333",
				Required:    true,
				Destination: &rpcAddressFlag,
			},
			&cli.StringFlag{
				Name:        "container-name",
				Usage:       "s3 container name to update eacl",
				Required:    true,
				Destination: &containerIDFlag,
			},
			&cli.StringFlag{
				Name:        "namespace",
				Usage:       "namespace for container name resolution",
				Required:    false,
				Destination: &namespaceFlag,
			},
			&cli.BoolFlag{
				Name:        "apply",
				Usage:       "apply EACL changes to container",
				Required:    false,
				Destination: &applyFlag,
			},
		},
		Action: func(_ *cli.Context) error {
			ctx, log := prepare()

			v := viper.New()
			v.AutomaticEnv()
			v.SetConfigType("env")
			v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))

			password := wallet.GetPassword(v, envWalletGatePassphrase)
			if password == nil {
				var empty string
				password = &empty
			}
			gateCreds, err := wallet.GetKeyFromPath(gateWalletPathFlag, gateAccountAddressFlag, password)
			if err != nil {
				return cli.Exit(fmt.Sprintf("failed to get gate's private key: %s", err), 4)
			}

			ctx, cancel := context.WithCancel(ctx)
			defer cancel()

			poolCfg := PoolConfig{
				Key:     &gateCreds.PrivateKey,
				Address: peerAddressFlag,
			}

			anonKey, err := keys.NewPrivateKey()
			if err != nil {
				log.Fatal("obtainSecret: couldn't generate random key", zap.Error(err))
			}
			anonSigner := user.NewAutoIDSignerRFC6979(anonKey.PrivateKey)

			neoFS, err := createNeoFS(ctx, log, poolCfg, anonSigner, slicerEnabledFlag)
			if err != nil {
				return cli.Exit(fmt.Sprintf("failed to create NeoFS component: %s", err), 1)
			}

			obtainSecretOptions := &authmate.ObtainSecretOptions{
				SecretAddress:    accessKeyIDFlag,
				GatePrivateKey:   gateCreds,
				RPCHTTPEndpoints: []string{rpcAddressFlag},
			}

			agent := authmate.New(log, neoFS)
			or, err := agent.ObtainSecret(ctx, obtainSecretOptions)
			if err != nil {
				return cli.Exit(fmt.Sprintf("failed to obtain secret: %s", err), 5)
			}

			containerResolver, err := resolver.NewResolver(ctx, []string{rpcAddressFlag})
			if err != nil {
				return cli.Exit(fmt.Sprintf("create resolver: %s", err), 5)
			}

			containerID, err := containerResolver.ResolveCID(ctx, containerIDFlag, namespaceFlag)
			if err != nil {
				return cli.Exit(fmt.Sprintf("resolve container: %s", err), 5)
			}

			if _, err = fmt.Fprintln(os.Stdout, "Resolved CID:", containerID); err != nil {
				return cli.Exit(fmt.Sprintf("write resolved CID: %s", err), 5)
			}

			oldEacl, err := neoFS.ContainerEACL(ctx, containerID)
			if err != nil {
				return cli.Exit(fmt.Sprintf("failed to obtain old neofs EACL: %s", err), 1)
			}

			// remove any bucket ownership record type.
			updatedTable := handler.UpdateBucketOwnership(oldEacl.Records(), nil)
			oldEacl.SetRecords(updatedTable.Records())

			if applyFlag {
				var tcancel context.CancelFunc
				ctx, tcancel = context.WithTimeout(ctx, timeoutFlag)
				defer tcancel()

				if err = neoFS.SetContainerEACL(ctx, *oldEacl, or.SessionTokenV2); err != nil {
					return cli.Exit(fmt.Sprintf("failed to setup eacl: %s", err), 1)
				}
			} else {
				_, _ = fmt.Fprintln(os.Stdout, "New EACL table:")

				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				if err = enc.Encode(oldEacl.Records()); err != nil {
					return cli.Exit(fmt.Sprintf("failed to encode new neofs EACL records: %s", err), 1)
				}

				_, _ = fmt.Fprintln(os.Stdout, "\nuse --apply flag to apply EACL changes")
			}

			return nil
		},
	}

	return command
}
