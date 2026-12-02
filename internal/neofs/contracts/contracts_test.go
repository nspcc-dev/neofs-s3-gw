package contracts

import (
	"errors"
	"fmt"
	"testing"

	rpcNNS "github.com/nspcc-dev/neofs-contract/rpc/nns"
	"github.com/stretchr/testify/require"
)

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
