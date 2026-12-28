// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"reflect"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/bgpopt"
)

// Two members whose routing has drifted apart: gw1 has graceful restart,
// two paths, a redistribution, one more neighbor, OSPF and one more static
// route.
const routingOfTwo = `
schema_version: 2
interfaces:
  - {label: OUT-0001}
  - {label: IN-0001, virtual_router: VR-01}
virtual_routers:
  - {name: VR-01}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01}
gateways:
  - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d
    name: roswell-gw1
    interfaces:
      - {label: OUT-0001, addresses: [192.0.2.1/24], gateways: [192.0.2.254]}
      - {label: IN-0001, addresses: [10.201.20.1/24]}
    tunnel_interfaces:
      - {id: 1, addresses: [169.254.1.1/30]}
    virtual_routers:
      - name: VR-01
        static_routes:
          - {destination: 10.203.10.0/24, next_hop: interface, interface: TUN-0001}
          - {destination: 192.168.103.0/24, next_hop: interface, interface: TUN-0001, comment: the Check Point}
        bgp:
          asn: 65001
          router_id: 10.255.0.1
          graceful_restart: full
          restart_time: 120
          max_paths: 2
          deterministic_med: true
          redistribute: [static]
          options: {log_neighbor_changes: off}
          neighbors:
            - {address: 169.254.1.2, remote_as: 65003}
            - {address: 169.254.1.6, remote_as: 65004}
        ospf:
          router_id: 10.255.0.1
          redistribute: [connected]
          areas: [{area: 0.0.0.1, type: stub}]
          interfaces: [{interface: TUN-0001, area: 0.0.0.1}]
  - uuid: 6a3f3c69-7b58-4281-91e5-21804272c91e
    name: roswell-gw2
    interfaces:
      - {label: OUT-0001, addresses: [192.0.2.2/24]}
      - {label: IN-0001, addresses: [10.201.20.2/24]}
    tunnel_interfaces:
      - {id: 1, addresses: [169.254.2.1/30]}
    virtual_routers:
      - name: VR-01
        static_routes:
          - {destination: 192.168.103.0/24, next_hop: interface, interface: TUN-0001}
        bgp:
          asn: 65001
          router_id: 10.255.0.2
          neighbors:
            - {address: 169.254.2.2, remote_as: 65003}
`

// The routing of a Virtual Router is each member's own (D24), so it is set
// two times and it drifts apart. The configuration says what is different
// on the other member (D393), for the pages to show.
func TestTheConfigurationSaysWhatIsDifferentOnTheOtherMember(t *testing.T) {
	b, err := ParseFor([]byte(routingOfTwo), gw2, "roswell-gw2")
	if err != nil {
		t.Fatal(err)
	}
	got := b.RoutingOfOthers("VR-01")
	want := []MemberRouting{{UUID: gw1, Name: "roswell-gw1",
		BGP:          []string{"Graceful Restart", "Maximum Paths (ECMP)", "Deterministic MED", "Log Neighbor Changes", "the redistribution", "the number of neighbors (2, and 1 here)"},
		OSPF:         []string{"OSPF is set there and not here"},
		StaticRoutes: []string{"1 route is only there"}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("seen from gw2:\n got %+v\nwant %+v", got, want)
	}
	a, _ := ParseFor([]byte(routingOfTwo), gw1, "roswell-gw1")
	got = a.RoutingOfOthers("VR-01")
	if len(got) != 1 || got[0].Name != "roswell-gw2" || !reflect.DeepEqual(got[0].OSPF, []string{"OSPF is set here and not there"}) ||
		!reflect.DeepEqual(got[0].StaticRoutes, []string{"1 route is only here"}) || got[0].BGP[len(got[0].BGP)-1] != "the number of neighbors (1, and 2 here)" {
		t.Errorf("seen from gw1: %+v", got)
	}
	// A gateway alone has no other member, and members with the same
	// routing have no difference.
	alone, err := Parse([]byte("virtual_routers:\n  - {name: VR-01}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := alone.RoutingOfOthers("VR-01"); len(got) != 0 {
		t.Errorf("a gateway alone: %+v", got)
	}
	same, _ := ParseFor([]byte(twoGateways), gw2, "roswell-gw2")
	if got := same.RoutingOfOthers("VR-01"); len(got) != 1 || len(got[0].BGP) != 0 || len(got[0].OSPF) != 0 || !reflect.DeepEqual(got[0].StaticRoutes, []string{"1 route is only there"}) {
		t.Errorf("members with the same BGP: %+v", got)
	}
}

// The settings of the BGP or the OSPF of the other member can be copied
// (D393): the settings and the redistribution, not what is this member's
// own (the router ID, the networks, the neighbors, the OSPF interfaces).
func TestTheRoutingSettingsOfTheOtherMemberCanBeCopied(t *testing.T) {
	b, _ := ParseFor([]byte(routingOfTwo), gw2, "roswell-gw2")
	if err := b.CopyRoutingFrom("VR-01", "bgp", gw1); err != nil {
		t.Fatal(err)
	}
	if err := b.CopyRoutingFrom("VR-01", "ospf", gw1); err != nil {
		t.Fatal(err)
	}
	text, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	b, err = ParseFor(text, gw2, "roswell-gw2")
	if err != nil {
		t.Fatal(err)
	}
	g := b.VR("VR-01").BGP
	if g.GracefulRestart != "full" || g.RestartTime != 120 || g.MaxPaths != 2 || !g.DeterministicMED || !reflect.DeepEqual(g.Redistribute, []string{"static"}) ||
		bgpopt.Set(g.Options).Tri("log_neighbor_changes") != "off" {
		t.Errorf("the BGP settings were not copied: %+v", g)
	}
	if g.RouterID != "10.255.0.2" || len(g.Neighbors) != 1 || g.Neighbors[0].Address != "169.254.2.2" {
		t.Errorf("the copy changed what is this member's own: %+v", g)
	}
	o := b.VR("VR-01").OSPF
	if o == nil || !reflect.DeepEqual(o.Redistribute, []string{"connected"}) || len(o.Areas) != 1 || o.Areas[0].Type != "stub" || o.RouterID != "" || len(o.Interfaces) != 0 {
		t.Errorf("the OSPF settings were not copied, or more than the settings: %+v", o)
	}
	if got := b.RoutingOfOthers("VR-01"); !reflect.DeepEqual(got[0].BGP, []string{"the number of neighbors (2, and 1 here)"}) || len(got[0].OSPF) != 0 {
		t.Errorf("after the copy there is still a difference: %+v", got)
	}
	// The other member's routing is as it was.
	a, _ := ParseFor(text, gw1, "roswell-gw1")
	if g := a.VR("VR-01").BGP; g.RouterID != "10.255.0.1" || len(g.Neighbors) != 2 || len(a.VR("VR-01").OSPF.Interfaces) != 1 {
		t.Errorf("the copy changed the other member: %+v", g)
	}
	// What cannot be copied is said.
	for _, c := range []struct{ vr, what, from, want string }{
		{"VR-01", "bgp", "no-such-uuid", "is not a gateway of this configuration"},
		{"VR-09", "bgp", gw1, "there is no Virtual Router VR-09"},
		{"VR-01", "rip", gw1, "only BGP and OSPF can be copied"},
	} {
		if err := b.CopyRoutingFrom(c.vr, c.what, c.from); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("copy %s of %s from %s: %v", c.what, c.vr, c.from, err)
		}
	}
	a, _ = ParseFor([]byte(routingOfTwo), gw1, "roswell-gw1")
	if err := a.CopyRoutingFrom("VR-01", "ospf", gw2); err == nil || !strings.Contains(err.Error(), "roswell-gw2 has no OSPF in VR-01") {
		t.Errorf("a copy of OSPF from a member that has none: %v", err)
	}
}
