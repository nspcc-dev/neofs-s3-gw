package authmate

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/nspcc-dev/neo-go/pkg/core/state"
	"github.com/nspcc-dev/neo-go/pkg/core/transaction"
	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neo-go/pkg/neorpc"
	"github.com/nspcc-dev/neo-go/pkg/util"
	"github.com/nspcc-dev/neo-go/pkg/vm/stackitem"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	session2 "github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/stretchr/testify/require"
)

func TestBuildContractEntries(t *testing.T) {
	for _, count := range []int{1, session2.MaxSubjectsPerToken, session2.MaxSubjectsPerToken + 1, maxContractAccessBoxEntries} {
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
			require.Len(t, entries, (count+session2.MaxSubjectsPerToken-1)/session2.MaxSubjectsPerToken)

			for i, entry := range entries {
				from := i * session2.MaxSubjectsPerToken
				to := min(from+session2.MaxSubjectsPerToken, count)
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

func TestValidateIssueSecretOptions(t *testing.T) {
	owner, err := keys.NewPrivateKey()
	require.NoError(t, err)
	gateKeys := newGatewayPublicKeys(t, 1)
	valid := &IssueSecretOptions{
		NeoFSKey:        owner,
		GatesPublicKeys: gateKeys,
		Lifetime:        time.Hour,
		RPCHTTPEndpoints: []string{
			"http://rpc.example",
		},
	}
	require.NoError(t, validateIssueSecretOptions(valid))

	minimumLifetime := *valid
	minimumLifetime.Lifetime = MinAccessBoxLifetime
	require.NoError(t, validateIssueSecretOptions(&minimumLifetime))

	for _, tc := range []struct {
		name   string
		mutate func(*IssueSecretOptions)
		want   string
	}{
		{
			name: "no key",
			mutate: func(options *IssueSecretOptions) {
				options.NeoFSKey = nil
			},
			want: "NeoFS key",
		},
		{
			name: "no gateways",
			mutate: func(options *IssueSecretOptions) {
				options.GatesPublicKeys = nil
			},
			want: "gateway public key",
		},
		{
			name: "duplicate gateway",
			mutate: func(options *IssueSecretOptions) {
				options.GatesPublicKeys = []*keys.PublicKey{gateKeys[0], gateKeys[0]}
			},
			want: "duplicated",
		},
		{
			name: "zero lifetime",
			mutate: func(options *IssueSecretOptions) {
				options.Lifetime = 0
			},
			want: "lifetime",
		},
		{
			name: "short lifetime",
			mutate: func(options *IssueSecretOptions) {
				options.Lifetime = MinAccessBoxLifetime - time.Nanosecond
			},
			want: "must be at least",
		},
		{
			name: "long lifetime",
			mutate: func(options *IssueSecretOptions) {
				options.Lifetime = maxAccessBoxLifetime + time.Nanosecond
			},
			want: "exceeds",
		},
		{
			name: "skipped rules",
			mutate: func(options *IssueSecretOptions) {
				options.SkipSessionRules = true
			},
			want: "cannot be skipped",
		},
		{
			name: "invalid namespace",
			mutate: func(options *IssueSecretOptions) {
				options.Namespace = string([]byte{0xff})
			},
			want: "UTF-8",
		},
		{
			name: "no rpc endpoint",
			mutate: func(options *IssueSecretOptions) {
				options.RPCHTTPEndpoints = nil
			},
			want: "RPC HTTP endpoint",
		},
		{
			name: "auth container",
			mutate: func(options *IssueSecretOptions) {
				options.Container.FriendlyName = "legacy"
			},
			want: "auth containers are not supported",
		},
		{
			name: "container policies",
			mutate: func(options *IssueSecretOptions) {
				options.ContainerPolicies = ContainerPolicies{"region": "REP 1"}
			},
			want: "container policies are not supported",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := *valid
			tc.mutate(&options)
			require.ErrorContains(t, validateIssueSecretOptions(&options), tc.want)
		})
	}

	tooMany := *valid
	tooMany.GatesPublicKeys = newGatewayPublicKeys(t, maxContractAccessBoxEntries+1)
	require.ErrorContains(t, validateIssueSecretOptions(&tooMany), "too many")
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

func TestPutContractAccessBox(t *testing.T) {
	contractHash := util.Uint160{1}
	id := bytes.Repeat([]byte{2}, accessbox.ContractAccessBoxIDSize)
	entries := []contractAccessBoxEntry{
		{keys: [][]byte{{1}}, value: []byte("first")},
		{keys: [][]byte{{2}, {3}}, value: []byte("second")},
	}
	contract := &fakeAccessBoxContract{}
	runner := &fakeAccessBoxRunner{}
	waiter := &fakeAccessBoxWaiter{results: []*state.AppExecResult{
		accessBoxEventResult(accessBoxCreatedEvent(contractHash, id)),
		{},
	}}

	got, err := putContractAccessBox(context.Background(), contract, runner, waiter, contractHash, util.Uint160{4}, 42, entries)
	require.NoError(t, err)
	require.Equal(t, id, got)
	require.Equal(t, accessbox.S3ContractCategory, contract.category)
	require.Equal(t, entries[0].keys, contract.putKeys)
	require.Equal(t, entries[0].value, contract.putValue)
	require.Len(t, runner.scripts, 1)
	require.NotEmpty(t, runner.scripts[0])
	require.Len(t, waiter.calls, 2)
	for _, call := range waiter.calls {
		require.NoError(t, call.err)
	}
}

func TestPutContractAccessBoxWaitFailure(t *testing.T) {
	contractHash := util.Uint160{1}
	id := bytes.Repeat([]byte{2}, accessbox.ContractAccessBoxIDSize)
	entries := []contractAccessBoxEntry{
		{keys: [][]byte{{1}}, value: []byte("first")},
		{keys: [][]byte{{2}}, value: []byte("second")},
	}

	t.Run("initial transaction", func(t *testing.T) {
		contract := &fakeAccessBoxContract{putHash: util.Uint256{1}, putVUB: 42}
		waiter := &fakeAccessBoxWaiter{errs: []error{errors.New("timeout")}}

		got, err := putContractAccessBox(context.Background(), contract, nil, waiter, contractHash, util.Uint160{}, 1, entries)
		require.Nil(t, got)
		require.ErrorContains(t, err, "0x")
		require.ErrorContains(t, err, "may have been accepted")
	})

	t.Run("initial transaction submission", func(t *testing.T) {
		contract := &fakeAccessBoxContract{
			putHash: util.Uint256{1},
			putVUB:  42,
			putErr:  errors.New("rpc unavailable"),
		}

		got, err := putContractAccessBox(context.Background(), contract, nil, nil, contractHash, util.Uint160{}, 1, entries)
		require.Nil(t, got)
		require.ErrorContains(t, err, "0x")
		require.ErrorContains(t, err, "may have been accepted")
	})

	t.Run("append transaction", func(t *testing.T) {
		contract := &fakeAccessBoxContract{}
		runner := &fakeAccessBoxRunner{hashes: []util.Uint256{{2}}, vubs: []uint32{43}}
		waiter := &fakeAccessBoxWaiter{
			results: []*state.AppExecResult{accessBoxEventResult(accessBoxCreatedEvent(contractHash, id))},
			errs:    []error{nil, errors.New("timeout")},
		}

		got, err := putContractAccessBox(context.Background(), contract, runner, waiter, contractHash, util.Uint160{}, 1, entries)
		require.Equal(t, id, got)
		require.ErrorContains(t, err, "may have been accepted")
		require.ErrorContains(t, err, "0x")
	})

	t.Run("append transaction submission", func(t *testing.T) {
		contract := &fakeAccessBoxContract{}
		runner := &fakeAccessBoxRunner{
			hashes: []util.Uint256{{2}},
			vubs:   []uint32{43},
			err:    errors.New("rpc unavailable"),
		}
		waiter := &fakeAccessBoxWaiter{
			results: []*state.AppExecResult{accessBoxEventResult(accessBoxCreatedEvent(contractHash, id))},
		}

		got, err := putContractAccessBox(context.Background(), contract, runner, waiter, contractHash, util.Uint160{}, 1, entries)
		require.Equal(t, id, got)
		require.ErrorContains(t, err, "0x")
		require.ErrorContains(t, err, "may have been accepted")
	})
}

func TestPutContractAccessBoxWaitsForAlreadyAcceptedTransactions(t *testing.T) {
	contractHash := util.Uint160{1}
	id := bytes.Repeat([]byte{2}, accessbox.ContractAccessBoxIDSize)
	entries := []contractAccessBoxEntry{
		{keys: [][]byte{{1}}, value: []byte("first")},
		{keys: [][]byte{{2}}, value: []byte("second")},
	}
	contract := &fakeAccessBoxContract{
		putHash: util.Uint256{1},
		putVUB:  42,
		putErr:  neorpc.ErrAlreadyExists,
	}
	runner := &fakeAccessBoxRunner{
		hashes: []util.Uint256{{2}},
		vubs:   []uint32{43},
		err:    neorpc.ErrAlreadyExists,
	}
	waiter := &fakeAccessBoxWaiter{results: []*state.AppExecResult{
		accessBoxEventResult(accessBoxCreatedEvent(contractHash, id)),
		{},
	}}

	got, err := putContractAccessBox(context.Background(), contract, runner, waiter, contractHash, util.Uint160{}, 1, entries)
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

	batches, err := buildAccessBoxAppendBatches(contractHash, id, entries)
	require.NoError(t, err)
	require.Len(t, batches, 2)
	for _, batch := range batches {
		require.LessOrEqual(t, len(batch.script), transaction.MaxScriptLength)
	}

	_, err = buildAccessBoxAppendBatches(contractHash, id, []contractAccessBoxEntry{{
		keys:  [][]byte{{1}},
		value: bytes.Repeat([]byte{4}, transaction.MaxScriptLength),
	}})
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

type fakeAccessBoxContract struct {
	putHash  util.Uint256
	putVUB   uint32
	putErr   error
	category string
	putKeys  [][]byte
	putValue []byte
}

func (c *fakeAccessBoxContract) Put(_ util.Uint160, category string, _ *big.Int, keys [][]byte, value []byte) (util.Uint256, uint32, error) {
	c.category = category
	c.putKeys = keys
	c.putValue = value
	if c.putHash == (util.Uint256{}) {
		c.putHash[0] = 1
	}
	return c.putHash, c.putVUB, c.putErr
}

type fakeAccessBoxRunner struct {
	hashes  []util.Uint256
	vubs    []uint32
	err     error
	scripts [][]byte
}

func (r *fakeAccessBoxRunner) SendRun(script []byte) (util.Uint256, uint32, error) {
	r.scripts = append(r.scripts, append([]byte(nil), script...))
	i := len(r.scripts) - 1
	if i < len(r.hashes) {
		return r.hashes[i], r.vubs[i], r.err
	}
	if r.err != nil {
		return util.Uint256{}, 0, r.err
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
