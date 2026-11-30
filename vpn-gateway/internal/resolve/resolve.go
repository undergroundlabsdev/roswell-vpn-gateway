// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package resolve turns peer host names into addresses for the IKE
// daemons. A daemon runs inside an outside routing instance and cannot
// reach a name server through management, and it blocks for most of a
// minute on a name it cannot resolve (D77, D87). So vgwd, which runs in the
// default routing instance, does every lookup and a host name is never
// written into a daemon's configuration (D83).
package resolve

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// FileName holds the last known addresses, so that a gateway that starts
// while its name server is unreachable still brings its tunnels up.
const FileName = "peer-addresses.json"

// Lookup resolves a host name to addresses of one family.
type Lookup func(ctx context.Context, host string, v4 bool) ([]netip.Addr, error)

// System asks the operating system's resolver, which uses the management
// interface's name servers.
func System(ctx context.Context, host string, v4 bool) ([]netip.Addr, error) {
	network := "ip6"
	if v4 {
		network = "ip4"
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, network, host)
	if err != nil {
		return nil, err
	}
	for i := range ips {
		ips[i] = ips[i].Unmap()
	}
	return ips, nil
}

// Cache remembers the address in use for each name and family.
type Cache struct {
	lookup Lookup
	path   string

	mu    sync.Mutex
	known map[string]netip.Addr
}

func key(host string, v4 bool) string {
	fam := "6"
	if v4 {
		fam = "4"
	}
	return strings.ToLower(strings.TrimSuffix(host, ".")) + "/" + fam
}

// Open loads the cache kept in dir.
func Open(dir string, lookup Lookup) *Cache {
	c := &Cache{lookup: lookup, path: filepath.Join(dir, FileName), known: map[string]netip.Addr{}}
	if b, err := os.ReadFile(c.path); err == nil {
		_ = json.Unmarshal(b, &c.known)
	}
	return c
}

// Get returns the address in use for a name, if one is known.
func (c *Cache) Get(host string, v4 bool) (netip.Addr, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a, ok := c.known[key(host, v4)]
	return a, ok
}

// Want is a name to keep resolved.
type Want struct {
	Host string
	V4   bool
}

// Refresh looks every wanted name up again and reports whether an address
// in use changed. A name that does not resolve keeps its last address:
// a name server that is down must not take tunnels down. An address still
// among the answers is kept, so that a name with several addresses does
// not move the tunnel at every lookup. Names no longer wanted are forgotten.
func (c *Cache) Refresh(ctx context.Context, wants []Want) (changed bool, failed []string) {
	next := map[string]netip.Addr{}
	for _, w := range wants {
		k := key(w.Host, w.V4)
		if _, done := next[k]; done {
			continue
		}
		c.mu.Lock()
		old, had := c.known[k]
		c.mu.Unlock()
		addrs, err := c.lookup(ctx, w.Host, w.V4)
		var use netip.Addr
		for _, a := range addrs {
			if a.Is4() == w.V4 && a.IsValid() && !a.IsUnspecified() {
				if had && a == old {
					use = a
					break
				}
				if !use.IsValid() || a.Less(use) {
					use = a
				}
			}
		}
		switch {
		case err != nil || !use.IsValid():
			failed = append(failed, w.Host)
			if had {
				next[k] = old
			}
		default:
			next[k] = use
			if !had || use != old {
				changed = true
			}
		}
	}
	sort.Strings(failed)
	c.mu.Lock()
	c.known = next
	b, _ := json.MarshalIndent(next, "", "  ")
	c.mu.Unlock()
	tmp := c.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, c.path)
	}
	return changed, failed
}
