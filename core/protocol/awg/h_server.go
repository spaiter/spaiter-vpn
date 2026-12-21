package awg

// ServerOnly implements adapter.ServerEndpoint: the endpoint listens on a port and none of the
// peers currently programmed has an address to reach out to, so it only answers the peers that
// connect to it. A peer given an address by ReloadPeers makes it a client too. //H
func (e *Endpoint) ServerOnly() bool {
	if e.listenPort == 0 {
		return false
	}
	e.peerState.mu.Lock()
	defer e.peerState.mu.Unlock()
	for _, peer := range e.peerState.peers {
		if peer.Address != "" {
			return false
		}
	}
	return true
}
