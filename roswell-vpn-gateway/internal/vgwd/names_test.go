// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/cfgstore"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/engine"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/resolve"
)

// A gateway with one VPN Connection whose peer is given by host name.
const namedPeerConfig = `
interfaces:
  - {label: OUT-0001, addresses: [192.0.2.1/24], gateways: [192.0.2.254]}
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
virtual_routers:
  - name: VR-01
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
vpn_connections:
  - name: site-b
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: siteb.example.net
    auth: {local: {method: psk}, peer: {method: psk}, psk: correct-horse-battery}
    ike_profile: p1-swanctl-tui-Default
    ipsec_profile: p2-swanctl-tui-Default
    tunnel_interface: TUN-0001
`

type testSup struct {
	mu  sync.Mutex
	run map[string]string
}

func (s *testSup) Ensure(name string, argv, _ []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := strings.Join(argv, " ")
	if s.run[name] == cmd {
		return false
	}
	s.run[name] = cmd
	return true
}
func (s *testSup) Stop(name string) { s.mu.Lock(); delete(s.run, name); s.mu.Unlock() }
func (s *testSup) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for n := range s.run {
		out = append(out, n)
	}
	return out
}

// namesDaemon is vgwd on a fake machine, with the configuration above
// running, the local state on disk, and the name server look.
func namesDaemon(t *testing.T, look resolve.Lookup, kept string) (*daemon, *platform.Fake, *localstate.State) {
	t.Helper()
	dir := t.TempDir()
	f := platform.NewFake()
	for i, n := range []string{"enX0", "enX1", "enX2"} {
		f.PortList = append(f.PortList, platform.Port{Name: n, MAC: "02:00:00:00:00:0" + string(rune('0'+i)), InDefault: true})
	}
	f.PortList[0].AdminUp, f.PortList[0].LinkUp, f.PortList[0].DefaultRoute = true, true, true
	st := &localstate.State{Labels: map[string]localstate.Assignment{
		"Mgmt":     {Device: "enX0", MAC: "02:00:00:00:00:00"},
		"OUT-0001": {Device: "enX1", MAC: "02:00:00:00:00:01"},
		"IN-0001":  {Device: "enX2", MAC: "02:00:00:00:00:02"},
	}}
	if err := localstate.Save(dir, st); err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte(namedPeerConfig))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	store, err := cfgstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Promote(c, time.Now(), "test"); err != nil {
		t.Fatal(err)
	}
	// The address the last run kept, if any.
	if kept != "" {
		w := []resolve.Want{{Host: "siteb.example.net", V4: true}}
		r := resolve.Open(dir, func(context.Context, string, bool) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(kept)}, nil
		})
		if changed, _ := r.Refresh(t.Context(), w, resolve.Foreground); !changed {
			t.Fatal("the kept address was not written")
		}
	}
	d := &daemon{lx: &platform.Linux{StateDir: dir, SysRoot: dir}, store: store, ctx: t.Context(),
		eng: &engine.Engine{P: f, Sup: &testSup{run: map[string]string{}}}}
	d.names = resolve.Open(dir, look)
	d.eng.Resolve = d.names.Get
	d.keeper = resolve.NewKeeper(d.names, &d.mu, d.runningWants, d.namesChanged)
	return d, f, st
}

// remoteAddrs is what the IKE daemon of OUT-0001 was given as the peer.
func remoteAddrs(f *platform.Fake) string {
	conf := f.IKEConf[platform.Instance{Kind: platform.Outside, Number: 1}]
	for _, ln := range strings.Split(conf, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(ln), "remote_addrs = "); ok {
			return v
		}
	}
	return ""
}

// silentDNS never answers, whatever its context says, until the test ends.
func silentDNS(t *testing.T) (resolve.Lookup, *atomic.Int32) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	var calls atomic.Int32
	return func(context.Context, string, bool) ([]netip.Addr, error) {
		calls.Add(1)
		<-stop
		return nil, errors.New("stopped")
	}, &calls
}

// The start asks no name server (D332): with the name servers silent it
// applies at once, with the address the last run kept.
func TestStartUsesTheKeptAddressWithoutAsking(t *testing.T) {
	look, calls := silentDNS(t)
	d, f, st := namesDaemon(t, look, "198.51.100.7")
	running, err := d.store.Running()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	report, err := d.applyAtStart(running, st)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the start took %v", took)
	}
	if calls.Load() != 0 {
		t.Fatalf("the start asked the name server %d times", calls.Load())
	}
	if got := remoteAddrs(f); got != "198.51.100.7" {
		t.Fatalf("remote_addrs = %q", got)
	}
	for _, l := range report {
		if strings.Contains(l, "siteb.example.net") {
			t.Fatalf("a known name was reported: %q", l)
		}
	}
}

// A name never resolved waits, and says so; nothing else waits for it.
func TestStartWithANameNeverResolved(t *testing.T) {
	look, calls := silentDNS(t)
	d, f, st := namesDaemon(t, look, "")
	running, _ := d.store.Running()
	start := time.Now()
	report, err := d.applyAtStart(running, st)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second || calls.Load() != 0 {
		t.Fatalf("took %v, %d lookups", took, calls.Load())
	}
	if got := remoteAddrs(f); got != "" {
		t.Fatalf("a connection without an address was given to the daemon: %q", got)
	}
	if !strings.Contains(strings.Join(report, "\n"), "peer host name siteb.example.net has no known address yet") {
		t.Fatalf("%q", report)
	}
	// The inside of the gateway is in place all the same.
	if ports, _ := f.Ports(t.Context()); ports[2].In == nil || ports[2].In.Label() != "VR-01" {
		t.Fatalf("%+v", ports[2])
	}
}

// After the start, the background finds the name's new address and
// applies again; the lock is free while it waits for the name server.
func TestBackgroundAppliesAChangedAddress(t *testing.T) {
	var answer atomic.Value
	answer.Store("198.51.100.7")
	var held atomic.Bool
	var d *daemon
	d, f, st := namesDaemon(t, func(context.Context, string, bool) ([]netip.Addr, error) {
		if d.mu.TryLock() {
			d.mu.Unlock()
		} else {
			held.Store(true)
		}
		return []netip.Addr{netip.MustParseAddr(answer.Load().(string))}, nil
	}, "198.51.100.7")
	running, _ := d.store.Running()
	if _, err := d.applyAtStart(running, st); err != nil {
		t.Fatal(err)
	}
	f.Log = nil
	// The same answer: nothing is applied again.
	if d.keeper.Round(t.Context()) || len(f.Log) != 0 {
		t.Fatalf("applied again without a change: %v", f.Log)
	}
	answer.Store("198.51.100.9")
	if d.keeper.Round(t.Context()) {
		t.Fatal("the name did not resolve")
	}
	if got := remoteAddrs(f); got != "198.51.100.9" {
		t.Fatalf("remote_addrs = %q after the address changed", got)
	}
	if held.Load() {
		t.Fatal("vgwd's lock was held while the name server was asked")
	}
}

// A commit's lookups are bounded: a silent name server holds it up for
// resolve.Foreground at most, and the name keeps its address and is
// reported.
func TestCommitLookupIsBounded(t *testing.T) {
	was := resolve.Foreground
	resolve.Foreground = resolve.Bounds{Each: 100 * time.Millisecond, All: 200 * time.Millisecond}
	t.Cleanup(func() { resolve.Foreground = was })
	look, calls := silentDNS(t)
	d, f, st := namesDaemon(t, look, "198.51.100.7")
	running, _ := d.store.Running()
	start := time.Now()
	report, err := d.apply(running, st)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the apply took %v", took)
	}
	if calls.Load() == 0 {
		t.Fatal("a commit did not look the name up")
	}
	if got := remoteAddrs(f); got != "198.51.100.7" {
		t.Fatalf("remote_addrs = %q", got)
	}
	if !strings.Contains(strings.Join(report, "\n"), "peer host name siteb.example.net did not resolve. If the gateway has a last known address for it, the gateway uses that address") {
		t.Fatalf("%q", report)
	}
}
