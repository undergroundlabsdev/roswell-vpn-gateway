// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"slices"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

// "Used by" names everything that names the object (D389): a prefix list
// is used by route maps, BGP neighbors, BGP peer profiles, OSPF areas and
// OSPF interfaces; a BFD profile by BGP and by OSPF interfaces.
func TestUsedByCountsNeighborsAndOSPF(t *testing.T) {
	c, err := config.Parse([]byte(`
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      neighbors:
        - {address: 169.254.1.2, remote_as: 65009, ipv4: {prefix_list_in: FROM-PEER, prefix_list_out: TO-PEER}}
    ospf:
      areas: [{area: "5", options: {filter_list_in: AREA-IN}}]
      interfaces:
        - {interface: TUN-0001, area: "0", bfd: true, options: {bfd_profile: Palo-Alto, neighbor_filter: NBR}}
        - {interface: TUN-0002, area: "5"}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01, addresses: [169.254.2.1/30]}
bgp_peer_profiles:
  - {name: SITE-B, remote_as: 65003, ipv4: {prefix_list_in: FROM-PROFILE}}
prefix_lists:
  - {name: FROM-PEER, entries: [{prefix: 10.0.0.0/8}]}
  - {name: TO-PEER, entries: [{prefix: 10.1.0.0/16}]}
  - {name: FROM-PROFILE, entries: [{prefix: 10.2.0.0/16}]}
  - {name: AREA-IN, entries: [{prefix: 10.3.0.0/16}]}
  - {name: NBR, entries: [{prefix: 169.254.1.0/30}]}
  - {name: IN-MAP, entries: [{prefix: 10.4.0.0/16}]}
  - {name: SPARE, entries: [{prefix: 10.5.0.0/16}]}
route_maps:
  - {name: RM, rules: [{match_prefix_list: IN-MAP}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatal(ps)
	}
	lists, _ := policyOf(c)
	want := map[string][]string{
		"FROM-PEER":    {"VR-01: BGP neighbor 169.254.1.2, ipv4 routes in"},
		"TO-PEER":      {"VR-01: BGP neighbor 169.254.1.2, ipv4 routes out"},
		"FROM-PROFILE": {"BGP peer profile SITE-B, ipv4 routes in"},
		"AREA-IN":      {"VR-01: OSPF area 5"},
		"NBR":          {"VR-01: OSPF on TUN-0001"},
		"IN-MAP":       {"route map RM"},
		"SPARE":        {},
	}
	for _, l := range lists {
		if !slices.Equal(l.UsedBy, want[l.Name]) {
			t.Errorf("prefix list %s is used by %q, want %q", l.Name, l.UsedBy, want[l.Name])
		}
	}
	_, bfds := profilesOut(c)
	for _, b := range bfds {
		if b.Name == "Palo-Alto" && !slices.Equal(b.UsedBy, []string{"VR-01: OSPF on TUN-0001"}) {
			t.Errorf("BFD profile Palo-Alto is used by %q", b.UsedBy)
		}
	}
}
