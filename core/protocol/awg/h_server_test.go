package awg

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

var _ adapter.ServerEndpoint = (*Endpoint)(nil)

// The production endpoints (awg-in, awg3-in, wg-masque-in, wg-wdtt-in) listen and their peers
// have no address: server only, so not monitored. A client has a peer with an address, a listen
// port or not; with neither it is not called a server either.
func TestH_EndpointServerOnly(t *testing.T) {
	server := []option.AwgPeerOptions{{PublicKey: "a"}, {PublicKey: "b"}}
	client := []option.AwgPeerOptions{{PublicKey: "a", Address: "192.0.2.10", Port: 51820}}
	for _, test := range []struct {
		name       string
		listenPort uint16
		peers      []option.AwgPeerOptions
		want       bool
	}{
		{"listens, peers without address", 10863, server, true},
		{"listens, no peers yet", 10863, nil, true},
		{"listens, a peer with an address", 10863, client, false},
		{"client", 0, client, false},
		{"no listen port, no address", 0, server, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ep := &Endpoint{listenPort: test.listenPort, peerState: newPeerState(test.peers)}
			require.Equal(t, test.want, ep.ServerOnly())
		})
	}

	// the peers currently programmed count, not those the endpoint was created with
	ep := &Endpoint{listenPort: 10863, peerState: newPeerState(server)}
	ep.peerState.peers["c"] = client[0]
	require.False(t, ep.ServerOnly())
}
