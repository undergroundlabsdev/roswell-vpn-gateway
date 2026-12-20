// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package cluster

import (
	"net"
	"net/netip"
	"sync"
)

// Gate lets new members try to join side by side, one attempt at a time
// from each address (D363): a host that opens the cluster port and says
// nothing does not keep the new member waiting.
type Gate struct {
	mu   sync.Mutex
	busy map[string]bool
}

// maxEnrolling bounds the attempts at once.
const maxEnrolling = 64

// Enter lets an attempt from an address in; leave ends it.
func (g *Gate) Enter(from string) (leave func(), ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.busy[from] || len(g.busy) >= maxEnrolling {
		return nil, false
	}
	if g.busy == nil {
		g.busy = map[string]bool{}
	}
	g.busy[from] = true
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		delete(g.busy, from)
	}, true
}

// Host is the address of the other end of a connection, without the port
// and a zone.
func Host(a net.Addr) string {
	if a == nil {
		return ""
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return a.String()
	}
	return ap.Addr().Unmap().WithZone("").String()
}
