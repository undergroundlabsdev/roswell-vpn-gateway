// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

const keyed = `schema_version: 2
addresses: [{name: site-b-gw, value: 192.0.2.3}, {name: far.example.net, value: 192.0.2.3}]
tunnel_interfaces: [{id: 1, virtual_router: VR-01}]
vpn_connections:
  - name: site-b
    peer_address: [site-b-gw, 192.0.2.4]
    peer_id: {type: fqdn, value: b.example.com}
    auth: {local: {method: psk}, peer: {method: psk}, psk: the-key-of-site-b, peer_psk: the-peers-own-key}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0001
gateways:
  - uuid: u1
    name: gw1
    vpn_connections: [{name: site-b, outside_interface: OUT-0001, local_address: 192.0.2.1, local_id: {type: fqdn, value: gw1.example.com}}]
  - uuid: u2
    name: gw2
    vpn_connections: [{name: site-b, outside_interface: OUT-0001, local_address: 192.0.2.2, local_id: {type: fqdn, value: gw2.example.com}}]
`

// F59 (D363): a key that is kept stays with the peer addresses and the
// identities it was entered for, the value of an address object included.
func TestAKeptKeyGoesWhereItWasEnteredFor(t *testing.T) {
	parse := func(text string) *Config {
		t.Helper()
		c, err := ParseFor([]byte(text), "u1", "gw1")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	from := parse(keyed)
	b, err := from.Redact().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	shown := string(b)
	for what, c := range map[string]struct {
		old, new string
		kept     bool
	}{
		"nothing":                        {"tunnel_interface: TUN-0001", "tunnel_interface: TUN-0001", true},
		"a comment":                      {"tunnel_interface: TUN-0001", "tunnel_interface: TUN-0001\n    comment: hello", true},
		"one address less":               {"      - 192.0.2.4\n", "", true},
		"the object's address itself":    {"      - site-b-gw\n", "      - 192.0.2.3\n", true},
		"another address":                {"      - 192.0.2.4\n", "      - 198.51.100.66\n", false},
		"one address more":               {"      - 192.0.2.4\n", "      - 192.0.2.4\n      - 198.51.100.66\n", false},
		"the object's value":             {"value: 192.0.2.3", "value: 198.51.100.66", false},
		"the peer's identity":            {"value: b.example.com", "value: evil.example.com", false},
		"this gateway's identity":        {"value: gw1.example.com", "value: gwx.example.com", false},
		"the other gateway's identity":   {"value: gw2.example.com", "value: gwx.example.com", false},
		"this gateway's address":         {"local_address: 192.0.2.1", "local_address: 192.0.2.9", true},
		"a host name in the place of it": {"      - 192.0.2.4\n", "      - evil.example.net\n", false},
	} {
		text := strings.Replace(shown, c.old, c.new, 1)
		if text == shown && c.old != c.new {
			t.Fatalf("%s: not in\n%s", what, shown)
		}
		got := parse(text)
		missing := got.RestoreSecrets(from, nil)
		if c.kept && (len(missing) != 0 || got.VPNConnections[0].Auth.PSK != "the-key-of-site-b" || got.VPNConnections[0].Auth.PeerPSK != "the-peers-own-key") {
			t.Errorf("%s: the keys are not kept: %v", what, missing)
		}
		if !c.kept && (len(missing) == 0 || !strings.Contains(strings.Join(missing, "\n"), "again. The key that the gateway kept is for a different peer address or a different identity")) {
			t.Errorf("%s: the keys went along: %v", what, missing)
		}
	}
	// The running configuration may have it for the new address.
	moved := parse(strings.Replace(keyed, "192.0.2.4", "198.51.100.66", 1))
	back := parse(shown)
	if missing := back.RestoreSecrets(moved, from); len(missing) != 0 || back.VPNConnections[0].Auth.PSK != "the-key-of-site-b" {
		t.Errorf("back to what runs: %v", missing)
	}
}

func TestAnAddressObjectTakesNoKeyAlong(t *testing.T) {
	parse := func() *Config {
		c, err := ParseFor([]byte(keyed), "u1", "gw1")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	run := parse()
	c := parse()
	before := c.KeyPeers()
	c.Address("site-b-gw").Comment = "renamed"
	if lost := c.DropMovedKeys(before, run); len(lost) != 0 || c.VPNConnections[0].Auth.PSK == "" {
		t.Errorf("a comment: %v", lost)
	}
	*c.Address("site-b-gw") = Address{Name: "site-b-gw", Value: "198.51.100.66"}
	if lost := c.DropMovedKeys(before, run); len(lost) != 1 || !strings.Contains(lost[0], "site-b") || c.VPNConnections[0].Auth.PSK != "" || c.VPNConnections[0].Auth.PeerPSK != "" {
		t.Errorf("another value: %v, %+v", lost, c.VPNConnections[0].Auth)
	}
	// A new key for the new address; then back to the one that runs: its
	// key, and not the new one.
	c.VPNConnections[0].Auth.PSK = "a-key-for-the-new-one"
	before = c.KeyPeers()
	*c.Address("site-b-gw") = Address{Name: "site-b-gw", Value: "192.0.2.3"}
	if lost := c.DropMovedKeys(before, run); len(lost) != 0 || c.VPNConnections[0].Auth.PSK != "the-key-of-site-b" {
		t.Errorf("back: %v, %+v", lost, c.VPNConnections[0].Auth)
	}
	// An object that is gone leaves its name, which may be a host's.
	c = parse()
	c.VPNConnections[0].PeerAddresses = PeerAddrs{"far.example.net"}
	before = c.KeyPeers()
	c.Addresses = c.Addresses[:1]
	if lost := c.DropMovedKeys(before, run); len(lost) != 1 || c.VPNConnections[0].Auth.PSK != "" {
		t.Errorf("an object that is gone: %v", lost)
	}
}
