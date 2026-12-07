package authmate

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/nspcc-dev/neo-go/pkg/core/interop/interopnames"
	"github.com/nspcc-dev/neo-go/pkg/core/state"
	"github.com/nspcc-dev/neo-go/pkg/core/transaction"
	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neo-go/pkg/neorpc"
	"github.com/nspcc-dev/neo-go/pkg/smartcontract/callflag"
	"github.com/nspcc-dev/neo-go/pkg/util"
	"github.com/nspcc-dev/neo-go/pkg/vm"
	"github.com/nspcc-dev/neo-go/pkg/vm/stackitem"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/stretchr/testify/require"
)

func TestBuildContractEntries(t *testing.T) {
	for _, count := range []int{1, session.MaxSubjectsPerToken, session.MaxSubjectsPerToken + 1, 2*session.MaxSubjectsPerToken + 1} {
		t.Run("gateway count "+big.NewInt(int64(count)).String(), func(t *testing.T) {
			owner, err := keys.NewPrivateKey()
			require.NoError(t, err)
			gateKeys := newGatewayPublicKeys(t, count)
			options := &IssueSecretOptions{
				NeoFSKey:        owner,
				GatesPublicKeys: gateKeys,
			}

			lifetime := lifetimeOptions{
				IssuedAt: time.Now().Add(-time.Minute),
				ExpireAt: time.Now().Add(time.Hour),
			}
			gates, err := createTokens(options, lifetime, bytes.Repeat([]byte{1}, SecretLength))
			require.NoError(t, err)

			entries, err := buildContractEntries("team-a", gates, gateKeys)
			require.NoError(t, err)
			require.Len(t, entries, (count+session.MaxSubjectsPerToken-1)/session.MaxSubjectsPerToken)

			for i, entry := range entries {
				from := i * session.MaxSubjectsPerToken
				to := min(from+session.MaxSubjectsPerToken, count)
				require.Len(t, entry.keys, to-from)
				for j := range entry.keys {
					require.Equal(t, gateKeys[from+j].Bytes(), entry.keys[j])
				}

				var decoded accessbox.S3ContractEntry
				require.NoError(t, decoded.Unmarshal(entry.value))
				require.Equal(t, "team-a", decoded.Namespace)
			}
		})
	}
}

func TestCreateTokensUsesLifetimeIssuedAt(t *testing.T) {
	owner, err := keys.NewPrivateKey()
	require.NoError(t, err)
	gateKeys := newGatewayPublicKeys(t, 1)
	issuedAt := time.Date(2026, time.November, 30, 12, 34, 56, 789, time.UTC)
	lifetime := lifetimeOptions{
		IssuedAt: issuedAt,
		ExpireAt: issuedAt.Add(time.Hour),
	}

	gates, err := createTokens(&IssueSecretOptions{
		NeoFSKey:        owner,
		GatesPublicKeys: gateKeys,
	}, lifetime, bytes.Repeat([]byte{1}, SecretLength))
	require.NoError(t, err)
	require.Len(t, gates, 1)
	require.NotNil(t, gates[0].SessionTokenV2)
	require.Equal(t, issuedAt.Truncate(time.Second), gates[0].SessionTokenV2.Iat())
	require.Equal(t, issuedAt.Truncate(time.Second), gates[0].SessionTokenV2.Nbf())
	require.Equal(t, lifetime.ExpireAt.Truncate(time.Second), gates[0].SessionTokenV2.Exp())
}

func TestAccessBoxCreatedID(t *testing.T) {
	contractHash := util.Uint160{1}
	otherHash := util.Uint160{2}
	id := bytes.Repeat([]byte{3}, accessbox.ContractAccessBoxIDSize)

	for _, tc := range []struct {
		name   string
		result *state.AppExecResult
		want   []byte
		err    string
	}{
		{
			name: "matching event",
			result: accessBoxEventResult(
				accessBoxCreatedEvent(contractHash, id),
			),
			want: id,
		},
		{
			name: "ignore another contract",
			result: accessBoxEventResult(
				accessBoxCreatedEvent(otherHash, id),
				accessBoxCreatedEvent(contractHash, id),
			),
			want: id,
		},
		{
			name: "missing event",
			result: accessBoxEventResult(
				accessBoxCreatedEvent(otherHash, id),
			),
			err: "was not emitted",
		},
		{
			name: "duplicate matching event",
			result: accessBoxEventResult(
				accessBoxCreatedEvent(contractHash, id),
				accessBoxCreatedEvent(contractHash, id),
			),
			err: "multiple",
		},
		{
			name: "invalid id size",
			result: accessBoxEventResult(
				accessBoxCreatedEvent(contractHash, id[:accessbox.ContractAccessBoxIDSize-1]),
			),
			err: "invalid ID length",
		},
		{
			name: "malformed event item",
			result: accessBoxEventResult(state.NotificationEvent{
				ScriptHash: contractHash,
				Name:       "AccessBoxCreated",
				Item:       stackitem.NewArray(nil),
			}),
			err: "decode",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := accessBoxCreatedID(tc.result, contractHash)
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestAccessBoxEndpointErrors(t *testing.T) {
	first := errors.New("connection refused")
	second := errors.New("accessbox.neofs is not registered")

	err := accessBoxEndpointErrors([]error{
		accessBoxEndpointError("http://rpc-1:30333", "initialize RPC client", first),
		accessBoxEndpointError("http://rpc-2:30333", "resolve access box contract", second),
	})
	require.ErrorContains(t, err, "all RPC endpoints failed")
	require.ErrorContains(t, err, "http://rpc-1:30333")
	require.ErrorContains(t, err, "initialize RPC client")
	require.ErrorContains(t, err, "http://rpc-2:30333")
	require.ErrorContains(t, err, "resolve access box contract")
	require.ErrorIs(t, err, first)
	require.ErrorIs(t, err, second)

	require.EqualError(t, accessBoxEndpointErrors(nil), "RPC endpoints are required")
}
func TestBuildAccessBoxInitialScript(t *testing.T) {
	contractHash := util.Uint160{1}
	owner := util.Uint160{2}
	id := bytes.Repeat([]byte{3}, accessbox.ContractAccessBoxIDSize)
	entries := []contractAccessBoxEntry{
		{keys: [][]byte{{1}, {2}}, value: []byte("first")},
		{keys: [][]byte{{3}, {4}}, value: []byte("second")},
	}

	t.Run("uses put result for append calls", func(t *testing.T) {
		script, remaining, err := buildAccessBoxInitialScript(contractHash, owner, 42, entries)
		require.NoError(t, err)
		require.Empty(t, remaining)
		require.LessOrEqual(t, len(script), transaction.MaxScriptLength)

		machine := vm.New()
		machine.Load(script)
		var calls int
		machine.SyscallHandler = func(machine *vm.VM, syscall uint32) error {
			if syscall != interopnames.ToID([]byte(interopnames.SystemContractCall)) {
				return errors.New("unexpected syscall")
			}
			require.Equal(t, contractHash.BytesBE(), machine.Estack().Pop().Bytes())
			method := machine.Estack().Pop().String()
			require.Equal(t, big.NewInt(int64(callflag.All)), machine.Estack().Pop().BigInt())
			args := machine.Estack().Pop().Array()

			switch calls {
			case 0:
				require.Equal(t, "put", method)
				require.Len(t, args, 5)
				require.Equal(t, owner.BytesBE(), itemBytes(t, args[0]))
				require.Equal(t, accessbox.S3ContractCategory, string(itemBytes(t, args[1])))
				require.Equal(t, big.NewInt(42), itemInteger(t, args[2]))
				keys := args[3].Value().([]stackitem.Item)
				require.Len(t, keys, 2)
				require.Equal(t, []byte{1}, itemBytes(t, keys[0]))
				require.Equal(t, []byte{2}, itemBytes(t, keys[1]))
				require.Equal(t, entries[0].value, itemBytes(t, args[4]))
				machine.Estack().PushVal(id)
			case 1, 2:
				require.Equal(t, "append", method)
				require.Len(t, args, 3)
				require.Equal(t, id, itemBytes(t, args[0]))
				require.Equal(t, entries[1].keys[calls-1], itemBytes(t, args[1]))
				require.Equal(t, entries[1].value, itemBytes(t, args[2]))
				machine.Estack().PushItem(stackitem.Null{})
			default:
				return errors.New("unexpected contract call")
			}
			calls++
			return nil
		}

		require.NoError(t, machine.Run())
		require.Equal(t, 3, calls)
		require.Equal(t, id, machine.PopResult())
		require.Zero(t, machine.Estack().Len())
	})

	t.Run("leaves calls that do not fit", func(t *testing.T) {
		largeEntries := []contractAccessBoxEntry{
			{keys: [][]byte{{1}}, value: bytes.Repeat([]byte{1}, maxContractAccessBoxEntrySize)},
			{keys: [][]byte{{2}}, value: bytes.Repeat([]byte{2}, maxContractAccessBoxEntrySize)},
		}
		script, remaining, err := buildAccessBoxInitialScript(contractHash, owner, 42, largeEntries)
		require.NoError(t, err)
		require.LessOrEqual(t, len(script), transaction.MaxScriptLength)
		require.Len(t, remaining, 1)
		require.Equal(t, []byte{2}, remaining[0].keyID)
	})

	t.Run("rejects an initial entry that does not fit", func(t *testing.T) {
		_, _, err := buildAccessBoxInitialScript(contractHash, owner, 42, []contractAccessBoxEntry{{
			keys:  [][]byte{{1}},
			value: bytes.Repeat([]byte{1}, transaction.MaxScriptLength),
		}})
		require.ErrorContains(t, err, "initial access box entry does not fit")
	})
}

func TestPutContractAccessBox(t *testing.T) {
	contractHash := util.Uint160{1}
	id := bytes.Repeat([]byte{2}, accessbox.ContractAccessBoxIDSize)
	entries := []contractAccessBoxEntry{
		{keys: [][]byte{{1}}, value: []byte("first")},
		{keys: [][]byte{{2}, {3}}, value: []byte("second")},
	}
	runner := &fakeAccessBoxRunner{}
	waiter := &fakeAccessBoxWaiter{results: []*state.AppExecResult{accessBoxEventResult(accessBoxCreatedEvent(contractHash, id))}}

	got, err := putContractAccessBox(context.Background(), runner, waiter, contractHash, util.Uint160{4}, 42, entries)
	require.NoError(t, err)
	require.Equal(t, id, got)
	require.Len(t, runner.scripts, 1)
	require.NotEmpty(t, runner.scripts[0])
	require.Len(t, waiter.calls, 1)
	for _, call := range waiter.calls {
		require.NoError(t, call.err)
	}
}

func TestPutContractAccessBoxSendsRemainingEntries(t *testing.T) {
	contractHash := util.Uint160{1}
	id := bytes.Repeat([]byte{2}, accessbox.ContractAccessBoxIDSize)
	entries := []contractAccessBoxEntry{
		{keys: [][]byte{{1}}, value: bytes.Repeat([]byte{1}, maxContractAccessBoxEntrySize)},
		{keys: [][]byte{{2}}, value: bytes.Repeat([]byte{2}, maxContractAccessBoxEntrySize)},
	}
	runner := &fakeAccessBoxRunner{}
	waiter := &fakeAccessBoxWaiter{results: []*state.AppExecResult{
		accessBoxEventResult(accessBoxCreatedEvent(contractHash, id)),
		{},
	}}

	got, err := putContractAccessBox(context.Background(), runner, waiter, contractHash, util.Uint160{4}, 42, entries)
	require.NoError(t, err)
	require.Equal(t, id, got)
	require.Len(t, runner.scripts, 2)
	require.Len(t, waiter.calls, 2)

	// The first script contains Put only because the second entry would exceed
	// the transaction script limit. The remaining Append is still encoded with
	// the generated ID returned by that Put.
	machine := vm.New()
	machine.Load(runner.scripts[1])
	machine.SyscallHandler = func(machine *vm.VM, syscall uint32) error {
		if syscall != interopnames.ToID([]byte(interopnames.SystemContractCall)) {
			return errors.New("unexpected syscall")
		}
		require.Equal(t, contractHash.BytesBE(), machine.Estack().Pop().Bytes())
		require.Equal(t, "append", machine.Estack().Pop().String())
		require.Equal(t, big.NewInt(int64(callflag.All)), machine.Estack().Pop().BigInt())
		args := machine.Estack().Pop().Array()
		require.Len(t, args, 3)
		require.Equal(t, id, itemBytes(t, args[0]))
		require.Equal(t, entries[1].keys[0], itemBytes(t, args[1]))
		require.Equal(t, entries[1].value, itemBytes(t, args[2]))
		machine.Estack().PushItem(stackitem.Null{})
		return nil
	}
	require.NoError(t, machine.Run())
	require.Equal(t, 0, machine.Estack().Len())
}

func TestPutContractAccessBoxWaitFailure(t *testing.T) {
	contractHash := util.Uint160{1}
	id := bytes.Repeat([]byte{2}, accessbox.ContractAccessBoxIDSize)
	entries := []contractAccessBoxEntry{
		{keys: [][]byte{{1}}, value: bytes.Repeat([]byte{1}, maxContractAccessBoxEntrySize)},
		{keys: [][]byte{{2}}, value: bytes.Repeat([]byte{2}, maxContractAccessBoxEntrySize)},
	}

	t.Run("initial transaction", func(t *testing.T) {
		runner := &fakeAccessBoxRunner{hashes: []util.Uint256{{1}}, vubs: []uint32{42}}
		waiter := &fakeAccessBoxWaiter{errs: []error{errors.New("timeout")}}

		got, err := putContractAccessBox(context.Background(), runner, waiter, contractHash, util.Uint160{}, 1, entries)
		require.Nil(t, got)
		require.ErrorContains(t, err, "0x")
		require.ErrorContains(t, err, "may have been accepted")
	})

	t.Run("initial transaction submission", func(t *testing.T) {
		runner := &fakeAccessBoxRunner{
			hashes: []util.Uint256{{1}},
			vubs:   []uint32{42},
			err:    errors.New("rpc unavailable"),
		}

		got, err := putContractAccessBox(context.Background(), runner, nil, contractHash, util.Uint160{}, 1, entries)
		require.Nil(t, got)
		require.ErrorContains(t, err, "0x")
		require.ErrorContains(t, err, "may have been accepted")
	})

	t.Run("append transaction", func(t *testing.T) {
		runner := &fakeAccessBoxRunner{hashes: []util.Uint256{{1}, {2}}, vubs: []uint32{42, 43}}
		waiter := &fakeAccessBoxWaiter{
			results: []*state.AppExecResult{accessBoxEventResult(accessBoxCreatedEvent(contractHash, id))},
			errs:    []error{nil, errors.New("timeout")},
		}

		got, err := putContractAccessBox(context.Background(), runner, waiter, contractHash, util.Uint160{}, 1, entries)
		require.Equal(t, id, got)
		require.ErrorContains(t, err, "may have been accepted")
		require.ErrorContains(t, err, "0x")
	})

	t.Run("append transaction submission", func(t *testing.T) {
		runner := &fakeAccessBoxRunner{
			hashes: []util.Uint256{{1}, {2}},
			vubs:   []uint32{42, 43},
			errs:   []error{nil, errors.New("rpc unavailable")},
		}
		waiter := &fakeAccessBoxWaiter{
			results: []*state.AppExecResult{accessBoxEventResult(accessBoxCreatedEvent(contractHash, id))},
		}

		got, err := putContractAccessBox(context.Background(), runner, waiter, contractHash, util.Uint160{}, 1, entries)
		require.Equal(t, id, got)
		require.ErrorContains(t, err, "0x")
		require.ErrorContains(t, err, "may have been accepted")
	})
}

func TestPutContractAccessBoxWaitsForAlreadyAcceptedTransactions(t *testing.T) {
	contractHash := util.Uint160{1}
	id := bytes.Repeat([]byte{2}, accessbox.ContractAccessBoxIDSize)
	entries := []contractAccessBoxEntry{
		{keys: [][]byte{{1}}, value: bytes.Repeat([]byte{1}, maxContractAccessBoxEntrySize)},
		{keys: [][]byte{{2}}, value: bytes.Repeat([]byte{2}, maxContractAccessBoxEntrySize)},
	}
	runner := &fakeAccessBoxRunner{
		hashes: []util.Uint256{{1}, {2}},
		vubs:   []uint32{42, 43},
		err:    neorpc.ErrAlreadyExists,
	}
	waiter := &fakeAccessBoxWaiter{results: []*state.AppExecResult{
		accessBoxEventResult(accessBoxCreatedEvent(contractHash, id)),
		{},
	}}

	got, err := putContractAccessBox(context.Background(), runner, waiter, contractHash, util.Uint160{}, 1, entries)
	require.NoError(t, err)
	require.Equal(t, id, got)
	require.Len(t, waiter.calls, 2)
	require.ErrorIs(t, waiter.calls[0].err, neorpc.ErrAlreadyExists)
	require.ErrorIs(t, waiter.calls[1].err, neorpc.ErrAlreadyExists)
}

func TestBuildAccessBoxAppendBatches(t *testing.T) {
	contractHash := util.Uint160{1}
	id := bytes.Repeat([]byte{2}, accessbox.ContractAccessBoxIDSize)
	value := bytes.Repeat([]byte{3}, maxContractAccessBoxEntrySize)
	entries := []contractAccessBoxEntry{
		{keys: [][]byte{{1}, {2}}, value: value},
	}
	calls := accessBoxAppendCalls(entries, 2)

	batches, err := buildAccessBoxAppendBatches(contractHash, id, calls)
	require.NoError(t, err)
	require.Len(t, batches, 2)
	for _, batch := range batches {
		require.LessOrEqual(t, len(batch.script), transaction.MaxScriptLength)
	}

	_, err = buildAccessBoxAppendBatches(contractHash, id, accessBoxAppendCalls([]contractAccessBoxEntry{{
		keys:  [][]byte{{1}},
		value: bytes.Repeat([]byte{4}, transaction.MaxScriptLength),
	}}, 2))
	require.ErrorContains(t, err, "does not fit")
}

func TestNewAccessBoxSigner(t *testing.T) {
	key, err := keys.NewPrivateKey()
	require.NoError(t, err)
	accessBoxHash := util.Uint160{1}
	balanceHash := util.Uint160{2}

	signer := newAccessBoxSigner(key, accessBoxHash, balanceHash)
	require.Equal(t, transaction.CalledByEntry|transaction.Rules, signer.Signer.Scopes)
	require.Len(t, signer.Signer.Rules, 1)
	require.Equal(t, transaction.WitnessAllow, signer.Signer.Rules[0].Action)

	condition, ok := signer.Signer.Rules[0].Condition.(*transaction.ConditionAnd)
	require.True(t, ok)
	require.Len(t, *condition, 2)
	calledBy, ok := (*condition)[0].(*transaction.ConditionCalledByContract)
	require.True(t, ok)
	require.Equal(t, accessBoxHash, util.Uint160(*calledBy))
	scriptHash, ok := (*condition)[1].(*transaction.ConditionScriptHash)
	require.True(t, ok)
	require.Equal(t, balanceHash, util.Uint160(*scriptHash))
}

func newGatewayPublicKeys(t *testing.T, count int) []*keys.PublicKey {
	t.Helper()

	result := make([]*keys.PublicKey, count)
	for i := range result {
		key, err := keys.NewPrivateKey()
		require.NoError(t, err)
		result[i] = key.PublicKey()
	}
	return result
}

func accessBoxCreatedEvent(contractHash util.Uint160, id []byte) state.NotificationEvent {
	return state.NotificationEvent{
		ScriptHash: contractHash,
		Name:       "AccessBoxCreated",
		Item: stackitem.NewArray([]stackitem.Item{
			stackitem.NewByteArray(id),
		}),
	}
}

func accessBoxEventResult(events ...state.NotificationEvent) *state.AppExecResult {
	return &state.AppExecResult{Execution: state.Execution{Events: events}}
}

func itemBytes(t *testing.T, item stackitem.Item) []byte {
	t.Helper()
	result, err := item.TryBytes()
	require.NoError(t, err)
	return result
}

func itemInteger(t *testing.T, item stackitem.Item) *big.Int {
	t.Helper()
	result, err := item.TryInteger()
	require.NoError(t, err)
	return result
}

type fakeAccessBoxRunner struct {
	hashes  []util.Uint256
	vubs    []uint32
	err     error
	errs    []error
	scripts [][]byte
}

func (r *fakeAccessBoxRunner) SendRun(script []byte) (util.Uint256, uint32, error) {
	r.scripts = append(r.scripts, append([]byte(nil), script...))
	i := len(r.scripts) - 1
	err := r.err
	if i < len(r.errs) {
		err = r.errs[i]
	}
	if i < len(r.hashes) {
		return r.hashes[i], r.vubs[i], err
	}
	if err != nil {
		return util.Uint256{}, 0, err
	}
	var hash util.Uint256
	hash[0] = byte(i + 2)
	return hash, 0, nil
}

type fakeWaitCall struct {
	hash util.Uint256
	vub  uint32
	err  error
}

type fakeAccessBoxWaiter struct {
	results []*state.AppExecResult
	errs    []error
	calls   []fakeWaitCall
}

func (w *fakeAccessBoxWaiter) WaitSuccess(_ context.Context, hash util.Uint256, vub uint32, err error) (*state.AppExecResult, error) {
	w.calls = append(w.calls, fakeWaitCall{hash: hash, vub: vub, err: err})
	if err != nil && !errors.Is(err, neorpc.ErrAlreadyExists) {
		return nil, err
	}
	i := len(w.calls) - 1
	if i < len(w.errs) && w.errs[i] != nil {
		return nil, w.errs[i]
	}
	if i < len(w.results) {
		return w.results[i], nil
	}
	return &state.AppExecResult{}, nil
}
