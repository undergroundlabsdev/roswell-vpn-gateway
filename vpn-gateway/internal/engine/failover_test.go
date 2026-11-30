// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
)

const failoverText = cfgText + `  - name: fo
    outside_interface: OUT-0001
    local_address: 192.0.2.10
    peer_address: 192.0.2.4
    auth: {local: {method: psk}, peer: {method: psk}, psk: correct-horse-battery}
    ike_profile: p1-swanctl-tui-Default
    ipsec_profile: p2-swanctl-tui-Default
    tunnel_interface: TUN-0002
cluster_addresses:
  interfaces:
    - {label: OUT-0001, addresses: [192.0.2.10/24]}
    - {label: IN-0001, addresses: [10.201.22.1/24]}
`

// A Failover tunnel (D248) is loaded only on the member that holds the
// cluster addresses, and closed on the one that lost them.
func TestFailoverTunnelFollowsTheClusterAddress(t *testing.T) {
	e, f, _, _, st := setup(t)
	c, err := config.Parse([]byte(failoverText))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	ctx := context.Background()
	out1 := platform.Instance{Kind: platform.Outside, Number: 1}
	state := func() string {
		for _, s := range e.Tunnels(ctx, c) {
			if s.Name == "fo" {
				return s.State
			}
		}
		return "?"
	}

	// A gateway by itself has nobody to move the addresses with.
	report, err := e.Apply(ctx, c, st)
	if err != nil {
		t.Fatal(err)
	}
	if f.FailoverOn || e.Role() != RoleIdle || e.Release(ctx) == nil || !strings.Contains(strings.Join(report, "\n"), "are not in use") || strings.Contains(f.IKEConf[out1], "fo {") {
		t.Fatalf("without another member: on %v\n%s", f.FailoverOn, strings.Join(report, "\n"))
	}

	// In a cluster, on standby: the daemon runs, VRRP is let in from the
	// other member, and the tunnel is not loaded.
	c.SetPeerAddresses(map[string][]string{"OUT-0001": {"192.0.2.2/24"}})
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"unicast_src_ip 192.0.2.1\n", "        192.0.2.2 min_ttl 255\n", "192.0.2.10/24 dev enX1\n", "10.201.22.1/24 dev enX2\n", "track_interface {\n        enX2\n"} {
		if !strings.Contains(f.Failover, want) {
			t.Errorf("the daemon's file lacks %q:\n%s", want, f.Failover)
		}
	}
	if !f.FailoverOn || e.Role() != RoleStandby || e.RoleNow(ctx) != RoleStandby || state() != StateStandby {
		t.Errorf("standby: on %v, role %q, tunnel %q", f.FailoverOn, e.Role(), state())
	}
	if conf := f.IKEConf[out1]; !strings.Contains(conf, "site-b {") || strings.Contains(conf, "fo {") {
		t.Errorf("on standby the Failover tunnel is loaded, or the other is not:\n%s", conf)
	}
	if !strings.Contains(f.FilterText, "ip saddr 192.0.2.2 ip protocol vrrp ip ttl 255 counter accept") {
		t.Errorf("VRRP from the other member is not let in:\n%s", f.FilterText)
	}

	// The addresses come here: seen at once, and the tunnel is loaded.
	f.Held = map[netip.Addr]bool{netip.MustParseAddr("192.0.2.10"): true}
	if e.RoleNow(ctx) != RoleActive || e.Role() != RoleStandby {
		t.Fatalf("the addresses came: now %q, applied %q", e.RoleNow(ctx), e.Role())
	}
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if conf := f.IKEConf[out1]; e.Role() != RoleActive || !strings.Contains(conf, "fo {") || !strings.Contains(conf, "local_addrs = 192.0.2.10") {
		t.Errorf("active: role %q\n%s", e.Role(), conf)
	}

	// They leave again, handed over on request: the tunnel is taken out
	// and closed. A member that does not hold them has nothing to hand over.
	f.Log = nil
	if err := e.Release(ctx); err != nil || e.RoleNow(ctx) != RoleStandby || e.Release(ctx) == nil {
		t.Fatalf("hand over: %v, now %q", err, e.RoleNow(ctx))
	}
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	closed := false
	for _, l := range f.Log {
		closed = closed || strings.HasPrefix(l, "terminate fo ")
	}
	if !closed || strings.Contains(f.IKEConf[out1], "fo {") || e.Role() != RoleStandby {
		t.Errorf("after the addresses left: closed %v, role %q, log %v", closed, e.Role(), f.Log)
	}

	// Without cluster addresses the daemon is stopped.
	c.ClusterAddresses = nil
	c.VPNConnections = c.VPNConnections[:1]
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if f.FailoverOn || e.Role() != RoleNone {
		t.Errorf("without cluster addresses: on %v, role %q", f.FailoverOn, e.Role())
	}
}
