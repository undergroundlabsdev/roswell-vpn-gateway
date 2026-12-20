// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package frrrender

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

// A configuration kept since before D359 is rendered without being checked
// again: an address with a zone, which may hold line breaks, must add no
// line of its own to the routing daemon's configuration.
func TestAnAddressWithAZoneAddsNoLine(t *testing.T) {
	const evil = `"fe80::1%x\n injected"`
	c, err := config.Parse([]byte(`
interfaces:
  - {label: OUT-0001, addresses: ["2001:db8::1/64"], gateways: [` + evil + `]}
  - {label: IN-0001, virtual_router: VR-01, addresses: ["fd00:20::1/64"]}
virtual_routers:
  - name: VR-01
    static_routes:
      - {destination: "fd00:9::/64", next_hop: ip, gateway: ` + evil + `, interface: IN-0001}
    bgp:
      asn: 65001
      neighbors:
        - {address: ` + evil + `, remote_as: 65002, multihop: 2}
`))
	if err != nil {
		t.Fatal(err)
	}
	text, _ := Render(c, Names{Instance: func(l string) string { return l }, Device: func(l string) string { return l }})
	if strings.Contains(text, "injected") {
		t.Errorf("an address added a line:\n%s", text)
	}
}
