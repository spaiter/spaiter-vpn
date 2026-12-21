package monitoring

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

type fakeEndpoint struct {
	fakeOutbound
}

func (e *fakeEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error { return nil }

// fakeServerEndpoint is an endpoint implementing adapter.ServerEndpoint, as the awg and wireguard
// ones do.
type fakeServerEndpoint struct {
	fakeEndpoint
	server bool
}

func (e *fakeServerEndpoint) ServerOnly() bool { return e.server }

// An endpoint that only serves its peers (awg-in on a server: a listen port, no peer with an
// address) is not monitored: a URL test through it can never leave, and failed every cycle. A
// client endpoint, one that does not say, and the outbounds are, and a group listing a server
// endpoint does not fail the registry.
func TestH_ServerEndpointNotMonitored(t *testing.T) {
	direct := &fakeOutbound{tag: "direct"}
	grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"direct", "awg-in"}}
	m := newTestMonitor(t, nil, option.MonitoringOptions{}, direct, grp)
	m.endpointManager.(*fakeEndpointManager).list = []adapter.Endpoint{
		&fakeServerEndpoint{fakeEndpoint: fakeEndpoint{fakeOutbound{tag: "awg-in"}}, server: true},
		&fakeServerEndpoint{fakeEndpoint: fakeEndpoint{fakeOutbound{tag: "warp"}}, server: false},
		&fakeEndpoint{fakeOutbound{tag: "tailnet"}},
	}
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))

	check := func() {
		t.Helper()
		reg := m.reg()
		require.NotContains(t, reg.outbounds, "awg-in")
		for _, tag := range []string{"direct", "warp", "tailnet"} {
			require.Contains(t, reg.outbounds, tag)
		}
		require.NotContains(t, m.collectCycleTargets(), "awg-in")
		require.ElementsMatch(t, []string{"direct", "warp", "tailnet"}, m.collectCycleTargets())
		require.Equal(t, map[string]struct{}{"direct": {}}, reg.groups["grp"].outbounds)
		require.NotContains(t, reg.groups[""].outbounds, "awg-in")
		require.Error(t, m.TestNow("awg-in"), "not registered")
	}
	check()
	require.NoError(t, m.Reload())
	check()

	// a group listing a tag that is no endpoint at all still fails, as before
	grp.all = []string{"direct", "missing"}
	require.Error(t, m.Reload())
}
