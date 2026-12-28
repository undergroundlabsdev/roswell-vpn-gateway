// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

// The faults of function that the structure review of 2026-12-28 found in
// the routing configuration (D389).

const routingFaults = `
virtual_routers:
  - name: VR-01
    static_routes:
      - {destination: 10.9.0.0/16, next_hop: interface, interface: TUN-0001METRIC}
    ospf:
      redistribute: [connected, kernel]
      interfaces:
        - {interface: TUN-0001, area: "0"}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`

// The OSPF Redistribution tab offers the origin Kernel (D225), so the check
// must accept it.
func TestOSPFRedistributesKernelRoutes(t *testing.T) {
	c := parse(t, strings.Replace(routingFaults, "METRIC", "", 1))
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("OSPF with the origin kernel is refused: %v", ps)
	}
	c = parse(t, strings.Replace(strings.Replace(routingFaults, "METRIC", "", 1), "kernel", "rip", 1))
	ps := c.Validate()
	if len(ps) != 1 || !strings.Contains(ps[0].Text, "connected, static, bgp and kernel") {
		t.Errorf("an origin that OSPF does not have: %v", ps)
	}
}

// The number of a static route is the routing daemon's administrative
// distance, which is 1 to 255. A number outside that range was cut to 255
// with no message.
func TestStaticRouteDistanceRange(t *testing.T) {
	for metric, bad := range map[string]bool{"": false, ", metric: 1": false, ", metric: 255": false, ", metric: 256": true, ", metric: 70000": true, ", metric: -5": true} {
		c := parse(t, strings.Replace(routingFaults, "METRIC", metric, 1))
		ps := c.Validate()
		switch {
		case !bad && len(ps) != 0:
			t.Errorf("a route with%s is refused: %v", metric, ps)
		case bad && (len(ps) != 1 || !strings.Contains(ps[0].Text, "administrative distance") || !strings.Contains(ps[0].Text, "1 to 255") || !strings.Contains(ps[0].Where, "route 10.9.0.0/16")):
			t.Errorf("a route with%s: %v", metric, ps)
		}
	}
}

// An OSPF interface can say passive, active, or nothing (then the
// instance's "Passive by Default" decides). A bool could not say active.
func TestOSPFInterfacePassiveHasThreeStates(t *testing.T) {
	c := parse(t, `
virtual_routers:
  - name: VR-01
    ospf:
      options: {passive_default: true}
      interfaces:
        - {interface: TUN-0001, area: "0", passive: false}
        - {interface: TUN-0002, area: "0"}
        - {interface: TUN-0003, area: "0", passive: true}
  - name: VR-02
    ospf:
      interfaces:
        - {interface: TUN-0004, area: "0"}
        - {interface: TUN-0005, area: "0", passive: true}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01, addresses: [169.254.2.1/30]}
  - {id: 3, virtual_router: VR-01, addresses: [169.254.3.1/30]}
  - {id: 4, virtual_router: VR-02, addresses: [169.254.4.1/30]}
  - {id: 5, virtual_router: VR-02, addresses: [169.254.5.1/30]}
`)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatal(ps)
	}
	want := map[string]bool{"TUN-0001": false, "TUN-0002": true, "TUN-0003": true, "TUN-0004": false, "TUN-0005": true}
	for _, v := range c.VirtualRouters {
		for _, oi := range v.OSPF.Interfaces {
			if got := v.OSPF.IsPassive(oi); got != want[oi.Interface] {
				t.Errorf("%s: passive is %v, want %v", oi.Interface, got, want[oi.Interface])
			}
		}
	}
	// What was written stays written: an explicit "passive: false" is
	// not the same as no setting.
	out, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(out), "passive: false"); n != 1 {
		t.Errorf("the configuration text has %d times \"passive: false\", want 1:\n%s", n, out)
	}
}

// An ordinary area with a filter and nothing else is an entry with a
// reason: the check said "nothing is set for this area".
func TestOSPFAreaWithOnlyAFilterIsAccepted(t *testing.T) {
	text := `
virtual_routers:
  - name: VR-01
    ospf:
      areas: [{area: "5"OPTIONS}]
      interfaces:
        - {interface: TUN-0001, area: "0"}
        - {interface: TUN-0002, area: "5"}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01, addresses: [169.254.2.1/30]}
prefix_lists:
  - {name: AREA-IN, entries: [{prefix: 10.3.0.0/16}]}
`
	if ps := parse(t, strings.Replace(text, "OPTIONS", ", options: {filter_list_in: AREA-IN}", 1)).Validate(); len(ps) != 0 {
		t.Errorf("an area with only a filter is refused: %v", ps)
	}
	if ps := parse(t, strings.Replace(text, "OPTIONS", "", 1)).Validate(); len(ps) != 1 || !strings.Contains(ps[0].Text, "nothing is set for this area") {
		t.Errorf("an area with nothing set: %v", ps)
	}
}

// A message of the BGP check names a field by its label on the page (D390),
// so that the admin finds it there.
func TestBGPMessagesNameTheLabelsOfThePage(t *testing.T) {
	text := `
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      neighbors:
        - {address: 169.254.1.2, remote_as: 65001NEIGHBOR}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`
	for add, want := range map[string]string{
		", local_as: 65009":                              "Local AS is only for a neighbor in a different AS (eBGP)",
		", multihop: 300":                                "eBGP Multihop must be 1 to 255",
		", keepalive: 30":                                "set Keepalive and Hold Time together",
		", keepalive: 30, hold: 60":                      "Hold Time must be 3 to 65535 seconds and at least three times Keepalive",
		", connect_retry: 70000":                         "Connect Retry must be 1 to 65535 seconds",
		", advertisement_interval: 700":                  "Advertisement Interval (MRAI) must be 0 to 600 seconds",
		", graceful_restart: maybe":                      "Graceful Restart \"maybe\" is not correct. Use helper, full or off, or leave it empty to inherit",
		", ipv4: {as_override: true}":                    "AS Override is only for a neighbor in a different AS (eBGP)",
		", options: {connected_check: enforce-multihop}": "Connected Check is only for a neighbor in a different AS (eBGP)",
		", options: {local_as_no_prepend: true}":         "a setting of Local AS is set (No Prepend or Replace AS), but Local AS is empty",
	} {
		ps := parse(t, strings.Replace(text, "NEIGHBOR", add, 1)).Validate()
		found := false
		for _, p := range ps {
			found = found || strings.Contains(p.Text, want)
		}
		if !found {
			t.Errorf("a neighbor with%s: wanted %q, got %v", add, want, ps)
		}
	}
	// Directly connected is 0 in the configuration text, and stays accepted.
	if ps := parse(t, strings.Replace(strings.Replace(text, "remote_as: 65001", "remote_as: 65002", 1), "NEIGHBOR", ", multihop: 0", 1)).Validate(); len(ps) != 0 {
		t.Errorf("multihop 0 is refused: %v", ps)
	}
}

// The form of before for large communities ("additive: true") becomes the
// one setting of D390 when the configuration is read, and is written so.
func TestTheOldLargeCommunitySettingIsConverted(t *testing.T) {
	c := parse(t, `
route_maps:
  - name: A
    rules:
      - {options: {set_large_communities: "65001:100:1", set_large_communities_additive: true}}
      - {options: {set_large_communities: "65001:100:2"}}
      - {options: {set_large_communities: "65001:100:3", set_large_communities_additive: true, set_large_communities_mode: replace}}
`)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatal(ps)
	}
	out, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if strings.Contains(text, "set_large_communities_additive") {
		t.Errorf("the form of before is written again:\n%s", text)
	}
	// The first says add; the second said nothing and still says nothing;
	// the third names the new setting, which wins.
	if strings.Count(text, "set_large_communities_mode: add") != 1 || strings.Count(text, "set_large_communities_mode: replace") != 1 || strings.Count(text, "set_large_communities_mode") != 2 {
		t.Errorf("after the conversion:\n%s", text)
	}
}
