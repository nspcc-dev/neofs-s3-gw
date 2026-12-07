package contracts

import (
	"context"
	"errors"
	"sync"

	"github.com/nspcc-dev/neo-go/pkg/rpcclient"
	"github.com/nspcc-dev/neo-go/pkg/rpcclient/invoker"
	"github.com/nspcc-dev/neo-go/pkg/util"
	rpcaccessbox "github.com/nspcc-dev/neofs-contract/rpc/accessbox"
	rpcNNS "github.com/nspcc-dev/neofs-contract/rpc/nns"
	"go.uber.org/zap"
)

type (
	// ResolvedContracts contains info about resolver contracts.
	ResolvedContracts struct {
		NetMapContract    util.Uint160
		ContainerContract util.Uint160
		NNSContractReader *rpcNNS.ContractReader
		// AccessBoxContractReader is nil when accessbox.neofs is not registered.
		AccessBoxContractReader *rpcaccessbox.ContractReader

		close func()
	}

	fsContractResolver interface {
		ResolveFSContract(string) (util.Uint160, error)
	}

	accessBoxReaderFactory func(util.Uint160) *rpcaccessbox.ContractReader

	resolverClient interface {
		Init() error
		Close()
		NewNNSReader() (fsContractResolver, *rpcNNS.ContractReader, accessBoxReaderFactory, error)
	}

	resolverClientFactory func(context.Context, string) (resolverClient, error)

	rpcResolverClient struct {
		client *rpcclient.Client
	}
)

// Close releases the RPC client backing the contract readers.
//
// It is safe to call Close more than once.
func (r ResolvedContracts) Close() {
	if r.close != nil {
		r.close()
	}
}

// ResolveContracts resolves required contracts and, when registered, Access Box.
func ResolveContracts(ctx context.Context, log *zap.Logger, rpcHTTPEndpoints []string) (ResolvedContracts, error) {
	return resolveContracts(ctx, log, rpcHTTPEndpoints, newRPCResolverClient)
}

func resolveContracts(ctx context.Context, log *zap.Logger, rpcHTTPEndpoints []string, newClient resolverClientFactory) (ResolvedContracts, error) {
	var result ResolvedContracts

	log = log.Named("resolveContracts")

	for _, endpoint := range rpcHTTPEndpoints {
		cl, err := newClient(ctx, endpoint)
		if err != nil {
			log.Info("could not instantiate RPC client", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}
		if err = cl.Init(); err != nil {
			cl.Close()
			log.Info("could not initialize RPC client", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}

		nnsResolver, nnsReader, newAccessBoxReader, err := cl.NewNNSReader()
		if err != nil {
			cl.Close()
			log.Info("couldn't create inferred reader", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}

		result = ResolvedContracts{NNSContractReader: nnsReader}

		result.NetMapContract, err = nnsResolver.ResolveFSContract(rpcNNS.NameNetmap)
		if err != nil {
			cl.Close()
			log.Info("couldn't resolve netmap contract", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}
		result.ContainerContract, err = nnsResolver.ResolveFSContract(rpcNNS.NameContainer)
		if err != nil {
			cl.Close()
			log.Info("couldn't resolve cotanier contract", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}
		accessBoxContract, err := nnsResolver.ResolveFSContract(rpcNNS.NameAccessBox)
		if err != nil {
			if isAccessBoxNNSAbsent(err) {
				result.close = sync.OnceFunc(cl.Close)
				log.Info("access box contract is not registered; contract access keys are disabled", zap.String("endpoint", endpoint))
				return result, nil
			}
			cl.Close()
			log.Info("couldn't resolve access box contract", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}
		result.AccessBoxContractReader = newAccessBoxReader(accessBoxContract)
		result.close = sync.OnceFunc(cl.Close)

		return result, nil
	}

	return ResolvedContracts{}, errors.New("could not initialize RPC client")
}

func newRPCResolverClient(ctx context.Context, endpoint string) (resolverClient, error) {
	cl, err := rpcclient.New(ctx, endpoint, rpcclient.Options{})
	if err != nil {
		return nil, err
	}

	return rpcResolverClient{client: cl}, nil
}

func (c rpcResolverClient) Init() error {
	return c.client.Init()
}

func (c rpcResolverClient) Close() {
	c.client.Close()
}

func (c rpcResolverClient) NewNNSReader() (fsContractResolver, *rpcNNS.ContractReader, accessBoxReaderFactory, error) {
	inv := invoker.New(c.client, nil)
	nnsReader, err := rpcNNS.NewInferredReader(c.client, inv)
	if err != nil {
		return nil, nil, nil, err
	}

	return nnsReader, nnsReader, func(hash util.Uint160) *rpcaccessbox.ContractReader {
		return rpcaccessbox.NewReader(inv, hash)
	}, nil
}

func isAccessBoxNNSAbsent(err error) bool {
	return errors.Is(err, rpcNNS.ErrDomainNotFound) || errors.Is(err, rpcNNS.ErrRecordNotFound)
}
