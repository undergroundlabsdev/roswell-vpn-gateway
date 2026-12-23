// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

const failoverShared = `
schema_version: 2
interfaces:
  - {label: OUT-0001}
  - {label: IN-0001, virtual_router: VR-01}
virtual_routers:
  - {name: VR-01}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01}
  - {id: 2, virtual_router: VR-01}
cluster_addresses:
  interfaces:
    - {label: OUT-0001, addresses: [192.0.2.10/24]}
    - {label: IN-0001, addresses: [10.201.22.1/24]}
vpn_connections:
  - name: fo
    peer_address: 192.0.2.3
    auth: {local: {method: psk}, peer: {method: psk}, psk: correct-horse-battery}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0001
gateways:
  - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d
    name: gw1
    interfaces:
      - {label: OUT-0001, addresses: [192.0.2.1/24]}
      - {label: IN-0001, addresses: [10.201.20.1/24]}
    tunnel_interfaces:
      - {id: 1, addresses: [169.254.3.1/30]}
      - {id: 2, addresses: [169.254.4.1/30]}
    vpn_connections:
      - {name: fo, outside_interface: OUT-0001, local_address: 192.0.2.10, local_id: {type: fqdn, value: cluster}}
  - uuid: 0b0f3f0e-8a55-4d4e-9d0c-0d7c1f6a2b11
    name: gw2
    interfaces:
      - {label: OUT-0001, addresses: [192.0.2.2/24]}
      - {label: IN-0001, addresses: [10.201.21.2/24]}
    tunnel_interfaces:
      - {id: 1, addresses: [169.254.9.9/30]}
      - {id: 2, addresses: [169.254.4.5/30]}
`

// A VPN Connection on a cluster address is a Failover tunnel (D248): one
// tunnel of the cluster, the same on both members.
func TestFailoverTunnelIsTheSameOnBothMembers(t *testing.T) {
	s, err := ParseShared([]byte(failoverShared))
	if err != nil {
		t.Fatal(err)
	}
	const gw1, gw2 = "cf61d42d-5d44-4c47-9bd8-63845817669d", "0b0f3f0e-8a55-4d4e-9d0c-0d7c1f6a2b11"
	v := s.View(gw1, "gw1")
	if !v.Failover(&v.VPNConnections[0]) {
		t.Fatal("a tunnel on a cluster address is not a Failover tunnel")
	}
	// Where the other member is, for VRRP.
	if got := v.PeerAddresses("OUT-0001"); len(got) != 1 || got[0] != "192.0.2.2/24" {
		t.Errorf("the other member on OUT-0001: %v", got)
	}
	// Saving one member's view gives the other member the same end.
	whole := s.with(gw1, "gw1", v)
	other := whole.View(gw2, "gw2")
	if o := other.VPNConnections[0]; o.Unplaced() || o.LocalAddress != "192.0.2.10" || o.OutsideInterface != "OUT-0001" || o.LocalID.Value != "cluster" {
		t.Errorf("the other member's end: %+v", o)
	}
	// Its Tunnel Interface has the same addresses on both; another Tunnel
	// Interface keeps each member's own.
	if t1, t2 := other.Tunnel("TUN-0001"), other.Tunnel("TUN-0002"); len(t1.Addresses) != 1 || t1.Addresses[0] != "169.254.3.1/30" || t2.Addresses[0] != "169.254.4.5/30" {
		t.Errorf("tunnel addresses on the other member: %v %v", t1.Addresses, t2.Addresses)
	}
	// And the same Local ID on both is right here, where elsewhere it is refused.
	if ps := other.ValidateAll(); len(ps) != 0 {
		t.Errorf("%v", ps)
	}
	// A change made on the other member comes back to the first: the ends
	// cannot drift apart.
	other.VPNConnections[0].LocalID.Value = "another"
	back := whole.with(gw2, "gw2", other).View(gw1, "gw1")
	if back.VPNConnections[0].LocalID.Value != "another" {
		t.Errorf("the first member's end after a change on the other: %+v", back.VPNConnections[0].LocalID)
	}
}

func TestClusterAddressChecks(t *testing.T) {
	for text, want := range map[string]string{
		"{vrid: 300}": "virtual router ID must be 1 to 255",
		"{interfaces: [{label: OUT-0009, addresses: [192.0.2.10/24]}]}":                      "does not exist",
		"{interfaces: [{label: OUT-0001, addresses: [192.0.2.10]}]}":                         "with its prefix length",
		"{interfaces: [{label: OUT-0001, addresses: [192.0.2.1/24]}]}":                       "is the own address of this gateway",
		"{interfaces: [{label: IN-0001, addresses: [10.201.22.1/24]}]}":                      "at least one Outside interface",
		"{interfaces: [{label: OUT-0001, addresses: [192.0.2.10/24, 192.0.2.10/24]}]}":       "given two times",
		"{interfaces: [{label: OUT-0001, addresses: [169.254.1.1/16]}]}":                     "cannot be a cluster address",
		"{interfaces: [{label: OUT-0001, addresses: [192.0.2.10/24, \"2001:db8::10/64\"]}]}": "",
	} {
		c, err := Parse([]byte("schema_version: 1\nvirtual_routers: [{name: VR-01}]\ninterfaces:\n  - {label: OUT-0001, addresses: [192.0.2.1/24]}\n  - {label: IN-0001, virtual_router: VR-01}\ncluster_addresses: " + text + "\n"))
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		got := ""
		for _, p := range c.Validate() {
			got += p.String() + "; "
		}
		if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
}
