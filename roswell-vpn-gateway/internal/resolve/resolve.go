// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package resolve turns peer host names into addresses for the IKE
// daemons. A daemon runs inside an outside routing instance and cannot
// reach a name server through management, and it blocks for most of a
// minute on a name it cannot resolve (D77, D87). So vgwd, which runs in the
// default routing instance, does every lookup and a host name is never
// written into a daemon's configuration (D83).
//
// No lookup holds anything up (D332): each is bounded, and so are the
// lookups of one round together; a start uses the addresses kept from the
// last run and asks no name server, and the Keeper looks the names up
// again in the background, without holding vgwd's lock while it waits.
package resolve

import (
	"context"
	"encoding/json"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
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

// Bounds limit how long lookups take (D332).
type Bounds struct {
	// Each is the most one name may take.
	Each time.Duration
	// All is the most the names of one round take together; a name that
	// has no answer by then counts as not resolved.
	All time.Duration
}

var (
	// Foreground is for an apply made under vgwd's lock: a commit, and
	// what the cluster or the PKI apply. A name server that does not
	// answer holds the commit up this long at most, and the name keeps its
	// last address. 6 seconds: the resolver waits 5 seconds for a name
	// server (resolv.conf's default) before it asks the next one, so a
	// first name server that is down still leaves time for the second.
	Foreground = Bounds{Each: 6 * time.Second, All: 8 * time.Second}
	// Background is for the Keeper, which holds nothing while it waits:
	// long enough for a resolver that tries every name server twice.
	Background = Bounds{Each: 20 * time.Second, All: time.Minute}
)

// Parallel is how many names are looked up at the same time.
const Parallel = 8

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

// Unknown lists the wanted names that have no address in use: their VPN
// Connections wait until they resolve.
func (c *Cache) Unknown(wants []Want) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, w := range wants {
		k := key(w.Host, w.V4)
		if _, ok := c.known[k]; !ok && !seen[k] {
			out = append(out, w.Host)
		}
		seen[k] = true
	}
	sort.Strings(out)
	return out
}

// Want is a name to keep resolved.
type Want struct {
	Host string
	V4   bool
}

// Answers are what a round of lookups found, by name and family. A name
// that did not answer in time, or answered with an error, is not in it.
type Answers map[string][]netip.Addr

// Lookup looks every wanted name up, Parallel at a time, each within
// b.Each and all within b.All. It returns by then even when the lookup
// function does not end: what it still waits for counts as no answer. It
// changes nothing.
func (c *Cache) Lookup(ctx context.Context, wants []Want, b Bounds) Answers {
	ctx, cancel := context.WithTimeout(ctx, b.All)
	defer cancel()
	var (
		mu   sync.Mutex
		ans  = Answers{}
		wg   sync.WaitGroup
		sem  = make(chan struct{}, Parallel)
		seen = map[string]bool{}
	)
	for _, w := range wants {
		k := key(w.Host, w.V4)
		if seen[k] {
			continue
		}
		seen[k] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			lctx, lcancel := context.WithTimeout(ctx, b.Each)
			defer lcancel()
			if addrs, err := c.bounded(lctx, w); err == nil {
				mu.Lock()
				ans[k] = addrs
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return ans
}

// bounded runs one lookup and gives up on it when ctx ends, also when the
// lookup function itself does not stop: it then ends by itself later.
func (c *Cache) bounded(ctx context.Context, w Want) ([]netip.Addr, error) {
	type result struct {
		addrs []netip.Addr
		err   error
	}
	done := make(chan result, 1)
	go func() {
		addrs, err := c.lookup(ctx, w.Host, w.V4)
		done <- result{addrs, err}
	}()
	select {
	case r := <-done:
		return r.addrs, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Update takes the answers of a round and reports whether an address in
// use changed. A name without an answer keeps its last address: a name
// server that is down must not take tunnels down. An address still among
// the answers is kept, so that a name with several addresses does not move
// the tunnel at every lookup. Names no longer wanted are forgotten. A
// wanted name the round did not look up (one a commit added meanwhile)
// counts as not resolved and keeps what it has.
func (c *Cache) Update(wants []Want, ans Answers) (changed bool, failed []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	next := map[string]netip.Addr{}
	seen := map[string]bool{}
	for _, w := range wants {
		k := key(w.Host, w.V4)
		if seen[k] {
			continue
		}
		seen[k] = true
		old, had := c.known[k]
		var use netip.Addr
		for _, a := range ans[k] {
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
		if !use.IsValid() {
			failed = append(failed, w.Host)
			if had {
				next[k] = old
			}
			continue
		}
		next[k] = use
		if !had || use != old {
			changed = true
		}
	}
	sort.Strings(failed)
	if !maps.Equal(next, c.known) {
		c.known = next
		if b, err := json.MarshalIndent(next, "", "  "); err == nil {
			tmp := c.path + ".tmp"
			if os.WriteFile(tmp, b, 0o600) == nil {
				_ = os.Rename(tmp, c.path)
			}
		}
	}
	return changed, failed
}

// Refresh looks every wanted name up again within b and takes the answers
// (Lookup, then Update).
func (c *Cache) Refresh(ctx context.Context, wants []Want, b Bounds) (changed bool, failed []string) {
	return c.Update(wants, c.Lookup(ctx, wants, b))
}

// Keeper looks the names of the running configuration up again in the
// background (D110, D131, D332): at once when it starts, then every Every,
// or every Retry while a name has no answer, and when asked to (Soon). It
// holds Lock to read what is wanted and to take the answers, never while
// it waits for a name server.
type Keeper struct {
	Cache *Cache
	// Lock is vgwd's: commits and the start take turns with it.
	Lock sync.Locker
	// Wants lists the names wanted now; called with Lock held. An error
	// skips the round, so that nothing is forgotten for it.
	Wants func() ([]Want, error)
	// Changed applies the running configuration again; called with Lock
	// held when an address in use changed.
	Changed func()
	// Every is the usual interval, Retry the one while a name has no
	// answer, Bounds those of each round.
	Every, Retry time.Duration
	Bounds       Bounds

	kick chan struct{}
}

// RetryInterval is how soon a name without an answer is tried again.
const RetryInterval = 30 * time.Second

// NewKeeper returns a Keeper with the usual intervals and Background bounds.
func NewKeeper(c *Cache, lock sync.Locker, wants func() ([]Want, error), changed func()) *Keeper {
	return &Keeper{Cache: c, Lock: lock, Wants: wants, Changed: changed,
		Every: 5 * time.Minute, Retry: RetryInterval, Bounds: Background, kick: make(chan struct{}, 1)}
}

// Soon asks for a round now, without waiting for it.
func (k *Keeper) Soon() {
	select {
	case k.kick <- struct{}{}:
	default:
	}
}

// Run makes rounds until ctx ends; the first at once.
func (k *Keeper) Run(ctx context.Context) {
	wait := time.Duration(0)
	for {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-k.kick:
			t.Stop()
		case <-t.C:
		}
		wait = k.Every
		if k.Round(ctx) && k.Retry > 0 && k.Retry < wait {
			wait = k.Retry
		}
	}
}

// Round looks the wanted names up once and applies again when an address
// in use changed. It reports whether a name had no answer.
func (k *Keeper) Round(ctx context.Context) (unresolved bool) {
	k.Lock.Lock()
	wants, err := k.Wants()
	k.Lock.Unlock()
	if err != nil {
		return false
	}
	ans := k.Cache.Lookup(ctx, wants, k.Bounds)
	if ctx.Err() != nil {
		return false
	}
	k.Lock.Lock()
	defer k.Lock.Unlock()
	// What is wanted now: a commit may have changed it meanwhile.
	if wants, err = k.Wants(); err != nil {
		return false
	}
	changed, failed := k.Cache.Update(wants, ans)
	if changed && k.Changed != nil {
		k.Changed()
	}
	return len(failed) > 0
}
