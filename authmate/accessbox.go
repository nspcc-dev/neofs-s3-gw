package authmate

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"time"
	"unicode/utf8"

	"github.com/nspcc-dev/neo-go/pkg/core/state"
	"github.com/nspcc-dev/neo-go/pkg/core/transaction"
	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neo-go/pkg/neorpc"
	"github.com/nspcc-dev/neo-go/pkg/rpcclient"
	"github.com/nspcc-dev/neo-go/pkg/rpcclient/actor"
	"github.com/nspcc-dev/neo-go/pkg/rpcclient/invoker"
	"github.com/nspcc-dev/neo-go/pkg/smartcontract"
	"github.com/nspcc-dev/neo-go/pkg/util"
	"github.com/nspcc-dev/neo-go/pkg/wallet"
	rpcaccessbox "github.com/nspcc-dev/neofs-contract/rpc/accessbox"
	rpcnns "github.com/nspcc-dev/neofs-contract/rpc/nns"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	session2 "github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"go.uber.org/zap"
)

const (
	maxContractAccessBoxEntries   = 100
	maxContractAccessBoxEntrySize = 65_000
	maxContractAccessBoxKeySize   = 47
	maxContractAccessBoxTotalSize = 256 * 1024
	maxAccessBoxLifetime          = 365 * 24 * time.Hour
	accessBoxClockSkew            = 30 * time.Second
	// MinAccessBoxLifetime leaves one minute of usable lifetime after
	// backdating issued-at for clock skew.
	MinAccessBoxLifetime = accessBoxClockSkew + time.Minute
)

type (
	contractAccessBoxEntry struct {
		keys  [][]byte
		value []byte
	}

	accessBoxContract interface {
		Put(util.Uint160, string, *big.Int, [][]byte, []byte) (util.Uint256, uint32, error)
	}

	accessBoxRunner interface {
		SendRun([]byte) (util.Uint256, uint32, error)
	}

	accessBoxWaiter interface {
		WaitSuccess(context.Context, util.Uint256, uint32, error) (*state.AppExecResult, error)
	}

	contractAccessBoxAppend struct {
		group int
		key   int
		keyID []byte
		value []byte
	}

	contractAccessBoxAppendBatch struct {
		script []byte
		first  contractAccessBoxAppend
		last   contractAccessBoxAppend
	}
)

func validateIssueSecretOptions(options *IssueSecretOptions) error {
	if options == nil {
		return errors.New("issue secret options are required")
	}
	if options.NeoFSKey == nil {
		return errors.New("NeoFS key is required")
	}
	if len(options.GatesPublicKeys) == 0 {
		return errors.New("at least one gateway public key is required")
	}
	if len(options.GatesPublicKeys) > maxContractAccessBoxEntries {
		return fmt.Errorf("too many gateway public keys: maximum is %d", maxContractAccessBoxEntries)
	}
	if options.Lifetime < MinAccessBoxLifetime {
		return fmt.Errorf("access box lifetime must be at least %s", MinAccessBoxLifetime)
	}
	if options.Lifetime > maxAccessBoxLifetime {
		return fmt.Errorf("access box lifetime exceeds %s", maxAccessBoxLifetime)
	}
	if options.SkipSessionRules {
		return errors.New("session token rules cannot be skipped for contract access boxes")
	}
	if !utf8.ValidString(options.Namespace) {
		return errors.New("namespace is not valid UTF-8")
	}
	if len(options.RPCHTTPEndpoints) == 0 {
		return errors.New("at least one RPC HTTP endpoint is required")
	}
	if !options.Container.ID.IsZero() || options.Container.FriendlyName != "" || options.Container.PlacementPolicy != "" {
		return errors.New("auth containers are not supported for contract access boxes")
	}
	if len(options.ContainerPolicies) != 0 {
		return errors.New("container policies are not supported for contract access boxes")
	}

	return validateContractGatewayKeys(options.GatesPublicKeys)
}

func validateContractGatewayKeys(publicKeys []*keys.PublicKey) error {
	seen := make(map[string]struct{}, len(publicKeys))
	for i, publicKey := range publicKeys {
		if publicKey == nil {
			return fmt.Errorf("gateway public key #%d is nil", i+1)
		}

		rawKey := publicKey.Bytes()
		if len(rawKey) == 0 {
			return fmt.Errorf("gateway public key #%d is empty", i+1)
		}
		if len(rawKey) > maxContractAccessBoxKeySize {
			return fmt.Errorf("gateway public key #%d is too long: maximum is %d bytes", i+1, maxContractAccessBoxKeySize)
		}
		if _, ok := seen[string(rawKey)]; ok {
			return fmt.Errorf("gateway public key #%d is duplicated", i+1)
		}
		seen[string(rawKey)] = struct{}{}
	}

	return nil
}

func buildContractEntries(namespace string, gatesData []*accessbox.GateData, publicKeys []*keys.PublicKey) ([]contractAccessBoxEntry, error) {
	if len(gatesData) == 0 {
		return nil, errors.New("no gateway session tokens")
	}
	if err := validateContractGatewayKeys(publicKeys); err != nil {
		return nil, err
	}
	if len(publicKeys) > maxContractAccessBoxEntries {
		return nil, fmt.Errorf("too many gateway public keys: maximum is %d", maxContractAccessBoxEntries)
	}

	expectedGroups := (len(publicKeys) + session2.MaxSubjectsPerToken - 1) / session2.MaxSubjectsPerToken
	if len(gatesData) != expectedGroups {
		return nil, fmt.Errorf("got %d gateway session token groups for %d gateway keys, expected %d",
			len(gatesData), len(publicKeys), expectedGroups)
	}

	entries := make([]contractAccessBoxEntry, 0, len(gatesData))
	totalSize := 0
	for i, gate := range gatesData {
		entry, err := accessbox.PackS3ContractEntry(namespace, gate)
		if err != nil {
			return nil, fmt.Errorf("pack gateway session token group #%d: %w", i+1, err)
		}
		value, err := entry.Marshal()
		if err != nil {
			return nil, fmt.Errorf("marshal gateway session token group #%d: %w", i+1, err)
		}
		if len(value) > maxContractAccessBoxEntrySize {
			return nil, fmt.Errorf("gateway session token group #%d is too large", i+1)
		}

		from := i * session2.MaxSubjectsPerToken
		to := min(from+session2.MaxSubjectsPerToken, len(publicKeys))
		entryKeys := make([][]byte, 0, to-from)
		for _, publicKey := range publicKeys[from:to] {
			if len(value) > maxContractAccessBoxTotalSize-totalSize {
				return nil, errors.New("contract access box entries are too large")
			}
			totalSize += len(value)
			entryKeys = append(entryKeys, append([]byte(nil), publicKey.Bytes()...))
		}

		entries = append(entries, contractAccessBoxEntry{keys: entryKeys, value: value})
	}

	return entries, nil
}

func openAccessBoxContract(ctx context.Context, log *zap.Logger, endpoints []string, key *keys.PrivateKey) (accessBoxContract, accessBoxRunner, accessBoxWaiter, util.Uint160, func(), error) {
	if key == nil {
		return nil, nil, nil, util.Uint160{}, nil, errors.New("NeoFS key is required")
	}
	if log == nil {
		log = zap.NewNop()
	}
	log = log.Named("accessbox")

	for _, endpoint := range endpoints {
		client, err := rpcclient.New(ctx, endpoint, rpcclient.Options{})
		if err != nil {
			log.Info("could not instantiate RPC client", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}
		if err = client.Init(); err != nil {
			client.Close()
			log.Info("could not initialize RPC client", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}

		reader, err := rpcnns.NewInferredReader(client, invoker.New(client, nil))
		if err != nil {
			client.Close()
			log.Info("could not create NNS reader", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}
		accessBoxHash, err := reader.ResolveFSContract(rpcnns.NameAccessBox)
		if err != nil {
			client.Close()
			log.Info("could not resolve access box contract", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}
		balanceHash, err := reader.ResolveFSContract(rpcnns.NameBalance)
		if err != nil {
			client.Close()
			log.Info("could not resolve balance contract", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}

		act, err := actor.New(client, []actor.SignerAccount{newAccessBoxSigner(key, accessBoxHash, balanceHash)})
		if err != nil {
			client.Close()
			log.Info("could not create access box actor", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}

		return rpcaccessbox.New(act, accessBoxHash), act, act, accessBoxHash, client.Close, nil
	}

	return nil, nil, nil, util.Uint160{}, nil, errors.New("could not initialize RPC client")
}

func newAccessBoxSigner(key *keys.PrivateKey, accessBoxHash, balanceHash util.Uint160) actor.SignerAccount {
	account := wallet.NewAccountFromPrivateKey(key)
	condition := transaction.ConditionAnd{
		(*transaction.ConditionCalledByContract)(&accessBoxHash),
		(*transaction.ConditionScriptHash)(&balanceHash),
	}

	return actor.SignerAccount{
		Signer: transaction.Signer{
			Account: account.ScriptHash(),
			Scopes:  transaction.CalledByEntry | transaction.Rules,
			Rules: []transaction.WitnessRule{{
				Action:    transaction.WitnessAllow,
				Condition: &condition,
			}},
		},
		Account: account,
	}
}

func putContractAccessBox(ctx context.Context, contract accessBoxContract, runner accessBoxRunner, waiter accessBoxWaiter, contractHash, owner util.Uint160, expiresAt int64, entries []contractAccessBoxEntry) ([]byte, error) {
	if len(entries) == 0 {
		return nil, errors.New("no contract access box entries")
	}

	txHash, vub, err := contract.Put(owner, accessbox.S3ContractCategory, big.NewInt(expiresAt), entries[0].keys, entries[0].value)
	result, err := waitContractTx(ctx, waiter, "initial access box", txHash, vub, err)
	if err != nil {
		return nil, err
	}

	id, err := accessBoxCreatedID(result, contractHash)
	if err != nil {
		return nil, fmt.Errorf("read created access box ID from initial transaction %s (valid until block %d): "+
			"the access box may have been created; inspect its application log before retrying: %w",
			formatTransactionHash(txHash), vub, err)
	}

	batches, err := buildAccessBoxAppendBatches(contractHash, id, entries[1:])
	if err != nil {
		return id, fmt.Errorf("build access box append transaction: %w", err)
	}
	if len(batches) != 0 && runner == nil {
		return id, errors.New("access box runner is required for append entries")
	}
	for _, batch := range batches {
		txHash, vub, err = runner.SendRun(batch.script)
		if _, err = waitContractTx(ctx, waiter, fmt.Sprintf("gateway session token entries %s", batch), txHash, vub, err); err != nil {
			return id, err
		}
	}

	return id, nil
}

// waitContractTx handles an outcome that may be ambiguous after a transaction
// was sent. An already-known transaction is passed to WaitSuccess so it can be
// retrieved instead of being treated as a failed submission.
func waitContractTx(ctx context.Context, waiter accessBoxWaiter, description string, txHash util.Uint256, vub uint32, sendErr error) (*state.AppExecResult, error) {
	if sendErr != nil && !errors.Is(sendErr, neorpc.ErrAlreadyExists) {
		return nil, contractTxError("submit "+description, txHash, vub, sendErr)
	}

	result, err := waiter.WaitSuccess(ctx, txHash, vub, sendErr)
	if err != nil {
		return nil, contractTxError("wait for "+description, txHash, vub, err)
	}

	return result, nil
}

func contractTxError(action string, txHash util.Uint256, vub uint32, err error) error {
	if txHash == (util.Uint256{}) {
		return fmt.Errorf("%s: %w", action, err)
	}

	return fmt.Errorf("%s transaction %s (valid until block %d): "+
		"its outcome is unknown and it may have been accepted; inspect its application log before retrying: %w",
		action, formatTransactionHash(txHash), vub, err)
}

func buildAccessBoxAppendBatches(contractHash util.Uint160, id []byte, entries []contractAccessBoxEntry) ([]contractAccessBoxAppendBatch, error) {
	var (
		batches []contractAccessBoxAppendBatch
		calls   []contractAccessBoxAppend
	)

	for i, entry := range entries {
		for j, key := range entry.keys {
			call := contractAccessBoxAppend{
				group: i + 2,
				key:   j + 1,
				keyID: key,
				value: entry.value,
			}
			candidate := append(calls, call)
			script, err := buildAccessBoxAppendScript(contractHash, id, candidate)
			if err != nil {
				return nil, err
			}
			if len(script) <= transaction.MaxScriptLength {
				calls = candidate
				continue
			}
			if len(calls) == 0 {
				return nil, fmt.Errorf("gateway session token group #%d, key #%d does not fit into a transaction", call.group, call.key)
			}

			script, err = buildAccessBoxAppendScript(contractHash, id, calls)
			if err != nil {
				return nil, err
			}
			batches = append(batches, contractAccessBoxAppendBatch{
				script: script,
				first:  calls[0],
				last:   calls[len(calls)-1],
			})
			calls = []contractAccessBoxAppend{call}
			script, err = buildAccessBoxAppendScript(contractHash, id, calls)
			if err != nil {
				return nil, err
			}
			if len(script) > transaction.MaxScriptLength {
				return nil, fmt.Errorf("gateway session token group #%d, key #%d does not fit into a transaction", call.group, call.key)
			}
		}
	}

	if len(calls) != 0 {
		script, err := buildAccessBoxAppendScript(contractHash, id, calls)
		if err != nil {
			return nil, err
		}
		batches = append(batches, contractAccessBoxAppendBatch{
			script: script,
			first:  calls[0],
			last:   calls[len(calls)-1],
		})
	}

	return batches, nil
}

func buildAccessBoxAppendScript(contractHash util.Uint160, id []byte, calls []contractAccessBoxAppend) ([]byte, error) {
	b := smartcontract.NewBuilder()
	for _, call := range calls {
		b.InvokeMethod(contractHash, "append", id, call.keyID, call.value)
	}
	return b.Script()
}

func (b contractAccessBoxAppendBatch) String() string {
	if b.first.group == b.last.group && b.first.key == b.last.key {
		return fmt.Sprintf("group #%d, key #%d", b.first.group, b.first.key)
	}
	return fmt.Sprintf("from group #%d, key #%d through group #%d, key #%d", b.first.group, b.first.key, b.last.group, b.last.key)
}

func accessBoxCreatedID(result *state.AppExecResult, contractHash util.Uint160) ([]byte, error) {
	if result == nil {
		return nil, errors.New("empty transaction result")
	}

	var event *rpcaccessbox.AccessBoxCreatedEvent
	for _, notification := range result.Events {
		if notification.ScriptHash != contractHash || notification.Name != "AccessBoxCreated" {
			continue
		}

		candidate := new(rpcaccessbox.AccessBoxCreatedEvent)
		if err := candidate.FromStackItem(notification.Item); err != nil {
			return nil, fmt.Errorf("decode AccessBoxCreated event: %w", err)
		}
		if event != nil {
			return nil, errors.New("multiple AccessBoxCreated events")
		}
		event = candidate
	}
	if event == nil {
		return nil, errors.New("AccessBoxCreated event was not emitted")
	}
	if len(event.Id) != accessbox.ContractAccessBoxIDSize {
		return nil, fmt.Errorf("AccessBoxCreated event has invalid ID length %d", len(event.Id))
	}

	return append([]byte(nil), event.Id...), nil
}

func formatTransactionHash(hash util.Uint256) string {
	return "0x" + hash.StringLE()
}
