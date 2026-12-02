package contracts

import (
	"context"
	"errors"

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
	}
)

// ResolveContracts resolves required contracts and, when registered, Access Box.
func ResolveContracts(ctx context.Context, log *zap.Logger, rpcHTTPEndpoints []string) (ResolvedContracts, error) {
	var (
		opt    rpcclient.Options
		result ResolvedContracts
	)

	log = log.Named("resolveContracts")

	for _, endpoint := range rpcHTTPEndpoints {
		cl, err := rpcclient.New(ctx, endpoint, opt)
		if err != nil {
			log.Info("could not instantiate RPC client", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}
		defer cl.Close()

		if err = cl.Init(); err != nil {
			log.Info("could not initialize RPC client", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}

		inv := invoker.New(cl, nil)
		nnsReader, err := rpcNNS.NewInferredReader(cl, inv)
		if err != nil {
			log.Info("couldn't create inferred reader", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}

		result.NNSContractReader = nnsReader

		result.NetMapContract, err = nnsReader.ResolveFSContract(rpcNNS.NameNetmap)
		if err != nil {
			log.Info("couldn't resolve netmap contract", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}
		result.ContainerContract, err = nnsReader.ResolveFSContract(rpcNNS.NameContainer)
		if err != nil {
			log.Info("couldn't resolve cotanier contract", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}
		accessBoxContract, err := nnsReader.ResolveFSContract(rpcNNS.NameAccessBox)
		if err != nil {
			if isAccessBoxNNSAbsent(err) {
				log.Info("access box contract is not registered; contract access keys are disabled", zap.String("endpoint", endpoint))
				return result, nil
			}
			log.Info("couldn't resolve access box contract", zap.String("endpoint", endpoint), zap.Error(err))
			continue
		}
		result.AccessBoxContractReader = rpcaccessbox.NewReader(inv, accessBoxContract)

		return result, nil
	}

	return result, errors.New("could not initialize RPC client")
}

func isAccessBoxNNSAbsent(err error) bool {
	return errors.Is(err, rpcNNS.ErrDomainNotFound) || errors.Is(err, rpcNNS.ErrRecordNotFound)
}
