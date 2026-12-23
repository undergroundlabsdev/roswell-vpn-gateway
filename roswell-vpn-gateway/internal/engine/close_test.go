// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
)

// Two VPN Connections on one Outside interface, to two peers.
const twoVPNs = cfgText + `  - name: site-c
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.4
    auth: {local: {method: psk}, peer: {method: psk}, psk: correct-horse-battery}
    ike_profile: p1-swanctl-tui-Default
    ipsec_profile: p2-swanctl-tui-Default
    tunnel_interface: TUN-0002
`

// closeSetup applies twoVPNs and gives each VPN Connection an established
// IKE SA: #1 for site-b, #2 for site-c.
func closeSetup(t *testing.T) (*Engine, *platform.Fake, *config.Config, *localstate.State) {
	t.Helper()
	e, f, _, _, st := setup(t)
	c := parseValid(t, twoVPNs)
	if _, err := e.Apply(context.Background(), c, st); err != nil {
		t.Fatal(err)
	}
	f.SAs = map[string][]platform.IKESA{"VR-OUT-0001": {
		{ID: 1, Name: "site-b", State: "ESTABLISHED", Local: netip.MustParseAddr("192.0.2.1"), Remote: netip.MustParseAddr("192.0.2.3")},
		{ID: 2, Name: "site-c", State: "ESTABLISHED", Local: netip.MustParseAddr("192.0.2.1"), Remote: netip.MustParseAddr("192.0.2.4")},
	}}
	f.Log = nil
	return e, f, c, st
}

func parseValid(t *testing.T, text string) *config.Config {
	t.Helper()
	c, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	return c
}

// at is the place of the first log entry that begins with prefix, or -1.
func at(log []string, prefix string) int {
	for i, l := range log {
		if strings.HasPrefix(l, prefix) {
			return i
		}
	}
	return -1
}

func saIDs(f *platform.Fake, label string) []uint32 {
	var ids []uint32
	for _, s := range f.SAs[label] {
		ids = append(ids, s.ID)
	}
	return ids
}

func closes(log []string) []string {
	var out []string
	for _, l := range log {
		if strings.HasPrefix(l, "close ") {
			out = append(out, l)
		}
	}
	return out
}

// The bug of D331: a commit that removed a VPN Connection closed the packet
// filter to its peer first, so the IKE delete never got through. Now its
// IKE SA is closed while the filter still lets the peer in, before
// anything else changes; the other VPN Connection is left alone.
func TestRemovedVPNIsClosedBeforeTheFilter(t *testing.T) {
	e, f, c, st := closeSetup(t)
	c.VPNConnections = c.VPNConnections[1:]
	report, err := e.Apply(context.Background(), c, st)
	if err != nil {
		t.Fatal(err)
	}
	closed, filter := at(f.Log, "close IKE_SA #1 site-b in VR-OUT-0001"), at(f.Log, "apply filter")
	if closed < 0 || filter < 0 || closed > filter {
		t.Fatalf("site-b not closed before the filter changed: %v", f.Log)
	}
	if tun := at(f.Log, "remove tunnel 1"); tun < 0 || closed > tun {
		t.Fatalf("site-b not closed before its Tunnel Interface went: %v", f.Log)
	}
	if f.Log[closed] != "close IKE_SA #1 site-b in VR-OUT-0001" {
		t.Fatalf("not closed gracefully: %s", f.Log[closed])
	}
	if got := closes(f.Log); len(got) != 1 {
		t.Fatalf("closed: %v", got)
	}
	if ids := saIDs(f, "VR-OUT-0001"); len(ids) != 1 || ids[0] != 2 {
		t.Fatalf("SAs left: %v", ids)
	}
	if strings.Contains(f.FilterText, "192.0.2.3") {
		t.Fatalf("the filter still lets the removed peer in:\n%s", f.FilterText)
	}
	if !strings.Contains(strings.Join(report, "\n"), "VPN Connection site-b: IKE SA #1 with 192.0.2.3 closed") {
		t.Fatalf("report: %v", report)
	}
}

// A commit that ends no tunnel closes nothing: not the same configuration
// again, not a change elsewhere.
func TestCommitThatEndsNoTunnelClosesNothing(t *testing.T) {
	e, f, c, st := closeSetup(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	c.VirtualRouters[0].StaticRoutes = append(c.VirtualRouters[0].StaticRoutes, config.StaticRoute{Destination: "10.204.0.0/16", NextHop: "interface", Interface: "TUN-0001"})
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if got := closes(f.Log); len(got) != 0 {
		t.Fatalf("closed: %v", got)
	}
	if ids := saIDs(f, "VR-OUT-0001"); len(ids) != 2 {
		t.Fatalf("SAs left: %v", ids)
	}
}

// Disabled, given another peer address or another local address: the
// tunnel the VPN Connection has ends, so it is closed first too.
func TestChangedVPNIsClosedBeforeTheFilter(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(c *config.Config)
	}{
		{"disabled", func(c *config.Config) { c.VPNConnections[0].Enabled = new(bool) }},
		{"another peer", func(c *config.Config) { c.VPNConnections[0].PeerAddresses = config.PeerAddrs{"192.0.2.5"} }},
		{"another local address", func(c *config.Config) {
			c.Interfaces[0].Addresses = append(c.Interfaces[0].Addresses, "192.0.2.2/24")
			c.VPNConnections[0].LocalAddress = "192.0.2.2"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, f, c, st := closeSetup(t)
			tc.change(c)
			if ps := c.Validate(); len(ps) != 0 {
				t.Fatalf("%v", ps)
			}
			if _, err := e.Apply(context.Background(), c, st); err != nil {
				t.Fatal(err)
			}
			closed := at(f.Log, "close IKE_SA #1 site-b in VR-OUT-0001")
			if first := at(f.Log, ""); closed != first {
				t.Fatalf("site-b not closed before anything else changed: %v", f.Log)
			}
			if got := closes(f.Log); len(got) != 1 {
				t.Fatalf("closed: %v", got)
			}
			if ids := saIDs(f, "VR-OUT-0001"); len(ids) != 1 || ids[0] != 2 {
				t.Fatalf("SAs left: %v", ids)
			}
		})
	}
}

// The last VPN Connections of an Outside interface go: their IKE SAs are
// closed before the filter changes and before the daemon stops; and when
// the Outside interface goes too, before its port leaves its instance.
func TestLastVPNsAreClosedBeforeTheirDaemonStops(t *testing.T) {
	for _, withInterface := range []bool{false, true} {
		e, f, c, st := closeSetup(t)
		c.VPNConnections = nil
		c.VirtualRouters[0].StaticRoutes = nil
		if withInterface {
			c.Interfaces = c.Interfaces[1:]
		}
		if ps := c.Validate(); len(ps) != 0 {
			t.Fatalf("%v", ps)
		}
		if _, err := e.Apply(context.Background(), c, st); err != nil {
			t.Fatal(err)
		}
		last := max(at(f.Log, "close IKE_SA #1 site-b"), at(f.Log, "close IKE_SA #2 site-c"))
		if at(f.Log, "close IKE_SA #1 site-b") < 0 || at(f.Log, "close IKE_SA #2 site-c") < 0 {
			t.Fatalf("not closed: %v", f.Log)
		}
		for _, later := range []string{"apply filter", "stop ike VR-OUT-0001"} {
			if i := at(f.Log, later); i < 0 || i < last {
				t.Fatalf("%q before the IKE SAs were closed: %v", later, f.Log)
			}
		}
		if withInterface {
			if i := at(f.Log, "hold enX1"); i < 0 || i < last {
				t.Fatalf("the Outside port was held before the IKE SAs were closed: %v", f.Log)
			}
		}
	}
}

// A peer that does not answer the delete holds the commit only so long:
// each IKE SA is given CloseWait, all of them together CloseBudget, and
// then they are closed without an answer.
func TestUnansweredPeerDoesNotHoldTheCommit(t *testing.T) {
	e, f, c, st := closeSetup(t)
	e.CloseWait, e.CloseBudget = 200*time.Millisecond, 200*time.Millisecond
	f.Unanswered = map[string]bool{"site-b": true, "site-c": true}
	c.VPNConnections = nil
	c.VirtualRouters[0].StaticRoutes = nil
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	start := time.Now()
	report, err := e.Apply(context.Background(), c, st)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the commit took %v", took)
	}
	got := closes(f.Log)
	if len(got) != 2 || got[0] != "close IKE_SA #1 site-b in VR-OUT-0001: no answer in 200ms, forced" ||
		got[1] != "close IKE_SA #2 site-c in VR-OUT-0001 at once" {
		t.Fatalf("closed: %v", got)
	}
	if i := at(f.Log, "apply filter"); i < at(f.Log, "close IKE_SA #2") {
		t.Fatalf("filter before the IKE SAs were closed: %v", f.Log)
	}
	if len(f.SAs["VR-OUT-0001"]) != 0 {
		t.Fatalf("SAs left: %v", f.SAs)
	}
	text := strings.Join(report, "\n")
	if !strings.Contains(text, "The peer did not answer the delete in 200ms") || !strings.Contains(text, "The gateway did not wait for the peer") {
		t.Fatalf("report: %v", report)
	}
}

// A peer told of the delete may start again at once, while the daemon
// still has the VPN Connection. Once the daemon has the new configuration
// such an IKE SA is closed too.
func TestPeerThatStartsAgainIsClosedAfterTheLoad(t *testing.T) {
	e, f, c, st := closeSetup(t)
	f.Restarts = map[string]bool{"site-b": true}
	c.VPNConnections = c.VPNConnections[1:]
	report, err := e.Apply(context.Background(), c, st)
	if err != nil {
		t.Fatal(err)
	}
	first, load, again := at(f.Log, "close IKE_SA #1 site-b"), at(f.Log, "load ike VR-OUT-0001"), at(f.Log, "close IKE_SA #1001 site-b in VR-OUT-0001 at once")
	if first < 0 || load < 0 || again < 0 || first > load || again < load {
		t.Fatalf("log: %v", f.Log)
	}
	if ids := saIDs(f, "VR-OUT-0001"); len(ids) != 1 || ids[0] != 2 {
		t.Fatalf("SAs left: %v", ids)
	}
	// The report names both closes (D339).
	said := strings.Join(report, "\n")
	if !strings.Contains(said, "VPN Connection site-b: IKE SA #1 with 192.0.2.3 closed (removed or disabled). The peer confirmed the delete") ||
		!strings.Contains(said, "VPN Connection site-b: IKE SA #1001 with 192.0.2.3 closed (removed or disabled). The gateway did not wait for the peer") {
		t.Errorf("report:\n%s", said)
	}
}

// strongSwan itself closes the IKE SAs of a connection it unloads when the
// connection starts by itself: the SA a peer started again at once is then
// gone before the engine's second pass, which closes nothing. The report
// still names it (D339).
func TestPeerThatStartsAgainIsClosedByTheDaemonAtTheLoad(t *testing.T) {
	e, f, c, st := closeSetup(t)
	f.Restarts = map[string]bool{"site-b": true}
	f.LoadCloses = map[string]bool{"site-b": true}
	c.VPNConnections = c.VPNConnections[1:]
	report, err := e.Apply(context.Background(), c, st)
	if err != nil {
		t.Fatal(err)
	}
	if at(f.Log, "daemon closes IKE_SA #1001 site-b in VR-OUT-0001 at the load") < 0 || at(f.Log, "close IKE_SA #1001") >= 0 {
		t.Fatalf("log: %v", f.Log)
	}
	if ids := saIDs(f, "VR-OUT-0001"); len(ids) != 1 || ids[0] != 2 {
		t.Fatalf("SAs left: %v", ids)
	}
	said := strings.Join(report, "\n")
	if !strings.Contains(said, "VPN Connection site-b: IKE SA #1 with 192.0.2.3 closed (removed or disabled). The peer confirmed the delete") ||
		!strings.Contains(said, "VPN Connection site-b: IKE SA #1001 with 192.0.2.3 closed by the IKE daemon when its new configuration was loaded (removed or disabled)") {
		t.Errorf("report:\n%s", said)
	}
	// site-c's SA, which the configuration keeps, is named nowhere.
	if strings.Contains(said, "#2 ") {
		t.Errorf("report:\n%s", said)
	}
}
