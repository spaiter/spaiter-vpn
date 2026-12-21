package adapter

import (
	"context"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type Endpoint interface {
	Lifecycle
	Type() string
	Tag() string
	Outbound
}

type OnDemandEndpoint interface {
	Endpoint
	OnDemand() bool
	SetKeepIdleConnections(keep bool)
}

// ServerEndpoint is implemented by WireGuard-style endpoints, which can run as a server: they
// listen on a port and wait for peers to connect, with no peer of their own to reach out to.
// Such an endpoint is still an Outbound to the router (its peers' tunnel addresses are routed
// through it), but it has no way out to the internet, so monitoring does not URL-test it. //H
type ServerEndpoint interface {
	ServerOnly() bool
}

type EndpointRegistry interface {
	option.EndpointOptionsRegistry
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, endpointType string, options any) (Endpoint, error)
}

type EndpointManager interface {
	Lifecycle
	StartEndpoint(endpoint Endpoint) error
	Endpoints() []Endpoint
	Get(tag string) (Endpoint, bool)
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, endpointType string, options any) error
}
