// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

// An IPv6 address may carry a zone, which Go takes whatever it holds, line
// breaks included. The addresses of the configuration are written into the
// files of the packet filter, the routing daemon and the system: none may
// have one (D359).
func TestAnAddressWithAZoneIsRefused(t *testing.T) {
	const evil = `"fe80::1%x\ninjected"`
	v6 := strings.NewReplacer("local_address: 192.0.2.1", `local_address: "2001:db8::1"`, "peer_address: 192.0.2.3", "peer_address: "+evil).Replace(good)
	object := strings.Replace(good, "virtual_routers:", "addresses:\n  - {name: far, value: "+evil+"}\nvirtual_routers:", 1)
	for name, c := range map[string]struct{ text, want string }{
		"gateway of an Outside interface": {strings.Replace(good, "gateways: [192.0.2.254]", "gateways: ["+evil+"]", 1), "is not an IP address"},
		"gateway of a static route":       {strings.Replace(good, "    static_routes:\n", "    static_routes:\n      - {destination: \"fd00:9::/64\", next_hop: ip, interface: IN-0001, gateway: "+evil+"}\n", 1), "is not an IP address"},
		"peer address":                    {v6, "is neither an IP address, a host name nor an address object"},
		"address object":                  {object, "is not an address"},
		"BGP neighbor":                    {strings.Replace(withBGP, "address: 10.99.0.1,", "address: "+evil+",", 1), "the address is not an IP address"},
	} {
		if !strings.Contains(c.text, evil) {
			t.Fatalf("%s: the test text lacks the address", name)
		}
		if ps := parse(t, c.text).Validate(); !strings.Contains(text(ps), c.want) {
			t.Errorf("%s: wanted %q, got:\n%s", name, c.want, text(ps))
		}
	}
	// The management settings, each in a section of its gateway.
	const raw = "fe80::1%x\ninjected"
	for name, s := range map[string]*System{
		"management gateway": {Gateways: []string{raw}},
		"management route":   {StaticRoutes: []SystemRoute{{Destination: "fd00:9::/64", Gateway: raw}}},
		"name server":        {DNSServers: []string{raw}},
	} {
		c := parse(t, good)
		c.System = s
		if ps := c.Validate(); !strings.Contains(text(ps), "is not an IP address") {
			t.Errorf("%s: accepted:\n%s", name, text(ps))
		}
	}
}

// A name server on the link is written with its interface, as resolv.conf
// has it: that zone, a plain interface name, stays allowed (D359).
func TestALinkLocalNameServerNamesItsInterface(t *testing.T) {
	for server, ok := range map[string]bool{
		"fe80::1%enX0": true, "fe80::1%enX0.4010": true, "2001:db8::53": true, "172.31.10.31": true,
		"fe80::1%en X0": false, "fe80::1%a/b": false, "fe80::1%averyveryverylongname": false, "fe80::1%": false,
	} {
		c := parse(t, good)
		c.System = &System{DNSServers: []string{server}}
		ps := c.Validate()
		if got := !strings.Contains(text(ps), "name server"); got != ok {
			t.Errorf("%s: accepted %v, want %v (%v)", server, got, ok, ps)
		}
	}
}
