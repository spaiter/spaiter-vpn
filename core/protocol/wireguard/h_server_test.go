package wireguard

import "github.com/sagernet/sing-box/adapter"

var _ adapter.ServerEndpoint = (*Endpoint)(nil)
