package authmate

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/nspcc-dev/neo-go/pkg/core/state"
	"github.com/nspcc-dev/neo-go/pkg/core/transaction"
	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neo-go/pkg/io"
	"github.com/nspcc-dev/neo-go/pkg/neorpc"
	"github.com/nspcc-dev/neo-go/pkg/rpcclient"
	"github.com/nspcc-dev/neo-go/pkg/rpcclient/actor"
	"github.com/nspcc-dev/neo-go/pkg/rpcclient/invoker"
	"github.com/nspcc-dev/neo-go/pkg/smartcontract/callflag"
	"github.com/nspcc-dev/neo-go/pkg/util"
	"github.com/nspcc-dev/neo-go/pkg/vm/emit"
	"github.com/nspcc-dev/neo-go/pkg/vm/opcode"
	"github.com/nspcc-dev/neo-go/pkg/wallet"
	rpcaccessbox "github.com/nspcc-dev/neofs-contract/rpc/accessbox"
	rpcnns "github.com/nspcc-dev/neofs-contract/rpc/nns"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"go.uber.org/zap"
)

const (
	// These mirror the Access Box contract limits. Append creates another
	// complete entry; it cannot increase either limit.
	maxContractAccessBoxEntrySize = 65_000
	maxContractAccessBoxTotalSize = 256 * 1024
	accessBoxClockSkew            = 30 * time.Second
)

type (
	contractAccessBoxEntry struct {
		keys  [][]byte
		value []byte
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

func buildContractEntries(namespace string, gatesData []*accessbox.GateData, publicKeys []*keys.PublicKey) ([]contractAccessBoxEntry, error) {
	if len(gatesData) == 0 {
		return nil, errors.New("no gateway session tokens")
	}

	expectedGroups := (len(publicKeys) + session.MaxSubjectsPerToken - 1) / session.MaxSubjectsPerToken
	if len(gatesData) != expectedGroups {
		return nil, fmt.Errorf("got %d gateway session token groups for %d gateway keys, expected %d",
			len(gatesData), len(publicKeys), expectedGroups)
	}

	entries := make([]contractAccessBoxEntry, 0, len(gatesData))
	totalSize := 0
	for keys := range slices.Chunk(publicKeys, session.MaxSubjectsPerToken) {
		i := len(entries)
		gate := gatesData[i]
		entry, err := accessbox.PackS3ContractEntry(namespace, gate)
		if err != nil {
			return nil, fmt.Errorf("pack gateway session token group #%d: %w", i+1, err)
		}
		value, err := entry.Marshal()
		if err != nil {
			return nil, fmt.Errorf("marshal gateway session token group #%d: %w", i+1, err)
		}
		if len(value) > maxContractAccessBoxEntrySize {
			return nil, fmt.Errorf("serialized gateway session token group #%d exceeds the contract's %d-byte per-entry limit",
				i+1, maxContractAccessBoxEntrySize)
		}

		entryKeys := make([][]byte, 0, len(keys))
		for _, publicKey := range keys {
			if len(value) > maxContractAccessBoxTotalSize-totalSize {
				return nil, fmt.Errorf("contract access box entries exceed the contract's %d-byte total limit", maxContractAccessBoxTotalSize)
			}
			totalSize += len(value)
			entryKeys = append(entryKeys, append([]byte(nil), publicKey.Bytes()...))
		}

		entries = append(entries, contractAccessBoxEntry{keys: entryKeys, value: value})
	}

	return entries, nil
}

func openAccessBoxContract(ctx context.Context, log *zap.Logger, endpoints []string, key *keys.PrivateKey) (accessBoxRunner, accessBoxWaiter, util.Uint160, func(), error) {
	if key == nil {
		return nil, nil, util.Uint160{}, nil, errors.New("NeoFS key is required")
	}
	if log == nil {
		log = zap.NewNop()
	}
	log = log.Named("accessbox")

	var errs []error
	for _, endpoint := range endpoints {
		client, err := rpcclient.New(ctx, endpoint, rpcclient.Options{})
		if err != nil {
			log.Info("could not instantiate RPC client", zap.String("endpoint", endpoint), zap.Error(err))
			errs = append(errs, accessBoxEndpointError(endpoint, "instantiate RPC client", err))
			continue
		}
		if err = client.Init(); err != nil {
			client.Close()
			log.Info("could not initialize RPC client", zap.String("endpoint", endpoint), zap.Error(err))
			errs = append(errs, accessBoxEndpointError(endpoint, "initialize RPC client", err))
			continue
		}

		reader, err := rpcnns.NewInferredReader(client, invoker.New(client, nil))
		if err != nil {
			client.Close()
			log.Info("could not create NNS reader", zap.String("endpoint", endpoint), zap.Error(err))
			errs = append(errs, accessBoxEndpointError(endpoint, "create NNS reader", err))
			continue
		}
		accessBoxHash, err := reader.ResolveFSContract(rpcnns.NameAccessBox)
		if err != nil {
			client.Close()
			log.Info("could not resolve access box contract", zap.String("endpoint", endpoint), zap.Error(err))
			errs = append(errs, accessBoxEndpointError(endpoint, "resolve access box contract", err))
			continue
		}
		balanceHash, err := reader.ResolveFSContract(rpcnns.NameBalance)
		if err != nil {
			client.Close()
			log.Info("could not resolve balance contract", zap.String("endpoint", endpoint), zap.Error(err))
			errs = append(errs, accessBoxEndpointError(endpoint, "resolve balance contract", err))
			continue
		}

		act, err := actor.New(client, []actor.SignerAccount{newAccessBoxSigner(key, accessBoxHash, balanceHash)})
		if err != nil {
			client.Close()
			log.Info("could not create access box actor", zap.String("endpoint", endpoint), zap.Error(err))
			errs = append(errs, accessBoxEndpointError(endpoint, "create access box actor", err))
			continue
		}

		return act, act, accessBoxHash, client.Close, nil
	}

	return nil, nil, util.Uint160{}, nil, accessBoxEndpointErrors(errs)
}

func accessBoxEndpointError(endpoint, stage string, err error) error {
	return fmt.Errorf("%q: %s: %w", endpoint, stage, err)
}

func accessBoxEndpointErrors(errs []error) error {
	if len(errs) == 0 {
		return errors.New("RPC endpoints are required")
	}

	return fmt.Errorf("all RPC endpoints failed: %w", errors.Join(errs...))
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

func putContractAccessBox(ctx context.Context, runner accessBoxRunner, waiter accessBoxWaiter, contractHash, owner util.Uint160, expiresAt int64, entries []contractAccessBoxEntry) ([]byte, error) {
	if len(entries) == 0 {
		return nil, errors.New("no contract access box entries")
	}
	if runner == nil {
		return nil, errors.New("access box runner is required")
	}

	initialScript, appendCalls, err := buildAccessBoxInitialScript(contractHash, owner, expiresAt, entries)
	if err != nil {
		return nil, fmt.Errorf("build initial access box transaction: %w", err)
	}

	txHash, vub, err := runner.SendRun(initialScript)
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

	batches, err := buildAccessBoxAppendBatches(contractHash, id, appendCalls)
	if err != nil {
		return id, fmt.Errorf("build access box append transaction: %w", err)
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

// buildAccessBoxInitialScript places the initial Put and as many Append calls
// as fit into one transaction. The ID returned by Put is kept in a local VM
// slot and supplied to every appended call. Calls that do not fit are returned
// for regular post-Put transactions.
func buildAccessBoxInitialScript(contractHash, owner util.Uint160, expiresAt int64, entries []contractAccessBoxEntry) ([]byte, []contractAccessBoxAppend, error) {
	calls := accessBoxAppendCalls(entries[1:], 2)
	script, err := buildAccessBoxInitialScriptWithCalls(contractHash, owner, expiresAt, entries[0], nil)
	if err != nil {
		return nil, nil, err
	}
	if len(script) > transaction.MaxScriptLength {
		return nil, nil, errors.New("initial access box entry does not fit into a transaction")
	}

	count := 0
	for count < len(calls) {
		candidate, err := buildAccessBoxInitialScriptWithCalls(contractHash, owner, expiresAt, entries[0], calls[:count+1])
		if err != nil {
			return nil, nil, err
		}
		if len(candidate) > transaction.MaxScriptLength {
			break
		}
		script = candidate
		count++
	}

	return script, calls[count:], nil
}

func buildAccessBoxInitialScriptWithCalls(contractHash, owner util.Uint160, expiresAt int64, entry contractAccessBoxEntry, calls []contractAccessBoxAppend) ([]byte, error) {
	w := io.NewBufBinWriter()
	emit.InitSlot(w.BinWriter, 1, 0)
	emit.AppCall(w.BinWriter, contractHash, "put", callflag.All,
		owner, accessbox.S3ContractCategory, big.NewInt(expiresAt), accessBoxKeyArgs(entry.keys), entry.value)
	emit.Opcodes(w.BinWriter, opcode.STLOC0)
	for _, call := range calls {
		emitAccessBoxAppend(w.BinWriter, contractHash, call)
	}
	emit.Opcodes(w.BinWriter, opcode.LDLOC0)
	if w.Err != nil {
		return nil, w.Err
	}

	return w.Bytes(), nil
}

func emitAccessBoxAppend(w *io.BinWriter, contractHash util.Uint160, call contractAccessBoxAppend) {
	// System.Contract.Call expects its arguments as [id, key, value]. The
	// returned ID lives in local slot 0, so push the other arguments first.
	emit.Bytes(w, call.value)
	emit.Bytes(w, call.keyID)
	emit.Opcodes(w, opcode.LDLOC0)
	emit.Int(w, 3)
	emit.Opcodes(w, opcode.PACK)
	emit.AppCallNoArgs(w, contractHash, "append", callflag.All)
	emit.Opcodes(w, opcode.DROP)
}

func accessBoxKeyArgs(keys [][]byte) []any {
	args := make([]any, len(keys))
	for i := range keys {
		args[i] = keys[i]
	}
	return args
}

func accessBoxAppendCalls(entries []contractAccessBoxEntry, firstGroup int) []contractAccessBoxAppend {
	count := 0
	for _, entry := range entries {
		count += len(entry.keys)
	}
	result := make([]contractAccessBoxAppend, 0, count)
	for i, entry := range entries {
		for j, key := range entry.keys {
			result = append(result, contractAccessBoxAppend{
				group: firstGroup + i,
				key:   j + 1,
				keyID: key,
				value: entry.value,
			})
		}
	}
	return result
}

func buildAccessBoxAppendBatches(contractHash util.Uint160, id []byte, pending []contractAccessBoxAppend) ([]contractAccessBoxAppendBatch, error) {
	var (
		batches []contractAccessBoxAppendBatch
		calls   []contractAccessBoxAppend
	)

	for _, call := range pending {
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
	w := io.NewBufBinWriter()
	for _, call := range calls {
		emit.AppCall(w.BinWriter, contractHash, "append", callflag.All, id, call.keyID, call.value)
		emit.Opcodes(w.BinWriter, opcode.DROP)
	}
	if w.Err != nil {
		return nil, w.Err
	}

	return w.Bytes(), nil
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
