package contracts

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/nspcc-dev/neo-go/pkg/util"
	rpcaccessbox "github.com/nspcc-dev/neofs-contract/rpc/accessbox"
	rpcNNS "github.com/nspcc-dev/neofs-contract/rpc/nns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

type closeStub struct {
	calls int
}

func (x *closeStub) Close() {
	x.calls++
}

func TestResolvedContractsClose(t *testing.T) {
	closer := new(closeStub)
	resolved := ResolvedContracts{close: sync.OnceFunc(closer.Close)}

	resolved.Close()
	resolved.Close()

	require.Equal(t, 1, closer.calls)
}

func TestIsAccessBoxNNSAbsent(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "absent domain",
			err:  fmt.Errorf("resolve accessbox.neofs: %w", rpcNNS.ErrDomainNotFound),
			want: true,
		},
		{
			name: "absent TXT record",
			err:  fmt.Errorf("resolve accessbox.neofs: %w", rpcNNS.ErrRecordNotFound),
			want: true,
		},
		{
			name: "invalid record",
			err:  errors.New("no valid addresses are found"),
		},
		{
			name: "RPC error",
			err:  errors.New("connection reset"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, isAccessBoxNNSAbsent(tc.err))
		})
	}
}

func TestResolveContractsFallsBackAndClosesFailedClient(t *testing.T) {
	failed := &resolverClientStub{newNNSReaderErr: errors.New("NNS is unavailable")}
	netmap := util.Uint160{1}
	container := util.Uint160{2}
	accessBox := util.Uint160{3}
	successful := &resolverClientStub{
		resolver: &fsContractResolverStub{contracts: map[string]util.Uint160{
			rpcNNS.NameNetmap:    netmap,
			rpcNNS.NameContainer: container,
			rpcNNS.NameAccessBox: accessBox,
		}},
		accessBoxReader: func(util.Uint160) *rpcaccessbox.ContractReader {
			return new(rpcaccessbox.ContractReader)
		},
	}

	var endpoints []string
	newClient := func(_ context.Context, endpoint string) (resolverClient, error) {
		endpoints = append(endpoints, endpoint)
		switch endpoint {
		case "http://failed":
			return failed, nil
		case "http://successful":
			return successful, nil
		default:
			return nil, errors.New("unexpected endpoint")
		}
	}

	resolved, err := resolveContracts(context.Background(), zap.NewNop(), []string{
		"http://failed", "http://successful",
	}, newClient)
	require.NoError(t, err)
	require.Equal(t, []string{"http://failed", "http://successful"}, endpoints)
	require.Equal(t, 1, failed.closeCalls, "the failed candidate must be closed before trying the next endpoint")
	require.Zero(t, successful.closeCalls, "the selected client's readers must remain usable")
	require.Equal(t, netmap, resolved.NetMapContract)
	require.Equal(t, container, resolved.ContainerContract)
	require.NotNil(t, resolved.AccessBoxContractReader)

	resolved.Close()
	resolved.Close()
	require.Equal(t, 1, successful.closeCalls)
}

func TestResolveContractsWithoutAccessBoxRetainsClient(t *testing.T) {
	client := &resolverClientStub{
		resolver: &fsContractResolverStub{
			contracts: map[string]util.Uint160{
				rpcNNS.NameNetmap:    {1},
				rpcNNS.NameContainer: {2},
			},
			errors: map[string]error{
				rpcNNS.NameAccessBox: rpcNNS.ErrDomainNotFound,
			},
		},
	}

	resolved, err := resolveContracts(context.Background(), zap.NewNop(), []string{"http://rpc"}, func(_ context.Context, endpoint string) (resolverClient, error) {
		require.Equal(t, "http://rpc", endpoint)
		return client, nil
	})
	require.NoError(t, err)
	require.Nil(t, resolved.AccessBoxContractReader)
	require.Equal(t, []string{
		rpcNNS.NameNetmap,
		rpcNNS.NameContainer,
		rpcNNS.NameAccessBox,
	}, client.resolver.(*fsContractResolverStub).calls)
	require.Zero(t, client.closeCalls, "the NNS reader still needs its RPC client")

	resolved.Close()
	resolved.Close()
	require.Equal(t, 1, client.closeCalls)
}

func TestResolveContractsDiscardsPartialResultOnFailure(t *testing.T) {
	client := &resolverClientStub{
		resolver: &fsContractResolverStub{
			contracts: map[string]util.Uint160{
				rpcNNS.NameNetmap: {1},
			},
			errors: map[string]error{
				rpcNNS.NameContainer: errors.New("container contract is unavailable"),
			},
		},
	}

	resolved, err := resolveContracts(context.Background(), zap.NewNop(), []string{"http://rpc"}, func(_ context.Context, endpoint string) (resolverClient, error) {
		require.Equal(t, "http://rpc", endpoint)
		return client, nil
	})
	require.Error(t, err)
	require.Zero(t, resolved, "failed resolution must not return a closed partial reader")
	require.Equal(t, 1, client.closeCalls)
}

type resolverClientStub struct {
	initErr         error
	newNNSReaderErr error
	resolver        fsContractResolver
	nnsReader       *rpcNNS.ContractReader
	accessBoxReader accessBoxReaderFactory
	closeCalls      int
}

func (x *resolverClientStub) Init() error {
	return x.initErr
}

func (x *resolverClientStub) Close() {
	x.closeCalls++
}

func (x *resolverClientStub) NewNNSReader() (fsContractResolver, *rpcNNS.ContractReader, accessBoxReaderFactory, error) {
	if x.newNNSReaderErr != nil {
		return nil, nil, nil, x.newNNSReaderErr
	}
	if x.nnsReader == nil {
		x.nnsReader = new(rpcNNS.ContractReader)
	}
	return x.resolver, x.nnsReader, x.accessBoxReader, nil
}

type fsContractResolverStub struct {
	contracts map[string]util.Uint160
	errors    map[string]error
	calls     []string
}

func (x *fsContractResolverStub) ResolveFSContract(name string) (util.Uint160, error) {
	x.calls = append(x.calls, name)
	if err := x.errors[name]; err != nil {
		return util.Uint160{}, err
	}
	return x.contracts[name], nil
}
