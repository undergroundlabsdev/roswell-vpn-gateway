// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package frrrender

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

func renderOf(t *testing.T, text string) string {
	t.Helper()
	c, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	out, _ := Render(c, Names{Instance: func(l string) string { return l }, Device: func(l string) string { return l }})
	return out
}

// With "Passive by Default" an interface can be made active (D389): its
// own "passive: false" is written as the routing daemon's "no ... passive".
// Without the instance setting, an interface that says active needs no line.
func TestOSPFPassiveByDefaultAndAnActiveInterface(t *testing.T) {
	out := renderOf(t, `
virtual_routers:
  - name: VR-01
    ospf:
      options: {passive_default: true}
      interfaces:
        - {interface: TUN-0001, area: "0", passive: false, address_families: [ipv4, ipv6]}
        - {interface: TUN-0002, area: "0"}
        - {interface: TUN-0003, area: "0", passive: true}
        - {interface: TUN-0005, area: "0", address_families: [ipv4, ipv6]}
  - name: VR-02
    ospf:
      interfaces:
        - {interface: TUN-0004, area: "0", passive: false}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30, "fd00:1::1/64"]}
  - {id: 2, virtual_router: VR-01, addresses: [169.254.2.1/30]}
  - {id: 3, virtual_router: VR-01, addresses: [169.254.3.1/30]}
  - {id: 4, virtual_router: VR-02, addresses: [169.254.4.1/30]}
  - {id: 5, virtual_router: VR-01, addresses: [169.254.5.1/30, "fd00:5::1/64"]}
`)
	block := func(dev string) string {
		_, rest, ok := strings.Cut(out, "interface "+dev+"\n")
		if !ok {
			t.Fatalf("no interface %s in:\n%s", dev, out)
		}
		b, _, _ := strings.Cut(rest, "exit\n")
		return b
	}
	if !strings.Contains(out, " passive-interface default\n") {
		t.Fatalf("the instance is not passive by default:\n%s", out)
	}
	// OSPFv3 has no "passive by default": an active interface needs no line there.
	if b := block("TUN-0001"); !strings.Contains(b, " no ip ospf passive\n") || strings.Contains(b, "ospf6 passive") {
		t.Errorf("the active interface:\n%s", b)
	}
	if b := block("TUN-0002"); strings.Contains(b, "passive") {
		t.Errorf("an interface with no setting has a line about passive:\n%s", b)
	}
	// "Passive by Default" is for OSPFv3 too (D393). The routing daemon
	// has no such word for OSPFv3, so each interface with no setting of
	// its own gets the line there.
	if b := block("TUN-0005"); !strings.Contains(b, " ipv6 ospf6 passive\n") || strings.Contains(b, "ip ospf passive") {
		t.Errorf("an interface with no setting, with IPv6, in an instance that is passive by default:\n%s", b)
	}
	if strings.Contains(out, "router ospf6 vrf VR-01\n") && strings.Contains(strings.SplitN(out, "router ospf6", 2)[1], "passive-interface default") {
		t.Errorf("OSPFv3 was given a line that it does not have:\n%s", out)
	}
	if b := block("TUN-0003"); !strings.Contains(b, " ip ospf passive\n") || strings.Contains(b, "no ip ospf passive") {
		t.Errorf("the passive interface:\n%s", b)
	}
	if b := block("TUN-0004"); strings.Contains(b, "passive") {
		t.Errorf("active without the instance setting needs no line:\n%s", b)
	}
}

// OSPF redistributes kernel routes, as its Redistribution tab offers (D225).
func TestOSPFRedistributesKernelRoutes(t *testing.T) {
	out := renderOf(t, `
virtual_routers:
  - name: VR-01
    ospf:
      redistribute: [kernel]
      interfaces: [{interface: TUN-0001, area: "0"}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`)
	if !strings.Contains(out, "router ospf vrf VR-01\n redistribute kernel\n") {
		t.Errorf("no redistribution of kernel routes:\n%s", out)
	}
}

// A built-in BFD profile that only an OSPF interface names is written: the
// routing daemon knows no profile that the file does not define.
func TestBuiltinBFDProfileOfAnOSPFInterfaceIsWritten(t *testing.T) {
	out := renderOf(t, `
virtual_routers:
  - name: VR-01
    ospf:
      interfaces: [{interface: TUN-0001, area: "0", bfd: true, options: {bfd_profile: Palo-Alto}}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`)
	if !strings.Contains(out, " ip ospf bfd profile Palo-Alto\n") {
		t.Fatalf("the interface does not name the profile:\n%s", out)
	}
	if !strings.Contains(out, "bfd\n profile Palo-Alto\n") {
		t.Errorf("the profile that the interface names is not defined:\n%s", out)
	}
}

// A route map rule says of its large communities if they are added to the
// route's or replace them, with one setting of two values (D390). The form
// of before, a yes for "add", is still read. With neither, they replace, as
// before, so that a running gateway changes nothing.
func TestLargeCommunitiesAreAddedOrReplaceByOneSetting(t *testing.T) {
	out := renderOf(t, `
virtual_routers:
  - name: VR-01
    bgp: {asn: 65001, neighbors: [{address: 169.254.1.2, remote_as: 65002, ipv4: {route_map_out: A}, ipv6: {route_map_out: B}}]}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30, "fd00:1::1/64"]}
route_maps:
  - {name: A, rules: [{options: {set_large_communities: "65001:100:1", set_large_communities_mode: add}}, {options: {set_large_communities: "65001:100:2", set_large_communities_mode: replace}}]}
  - {name: B, rules: [{options: {set_large_communities: "65001:100:3", set_large_communities_additive: true}}, {options: {set_large_communities: "65001:100:4"}}]}
`)
	for _, want := range []string{" set large-community 65001:100:1 additive\n", " set large-community 65001:100:2\n", " set large-community 65001:100:3 additive\n", " set large-community 65001:100:4\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("the routing daemon's configuration lacks %q:\n%s", want, out)
		}
	}
}
