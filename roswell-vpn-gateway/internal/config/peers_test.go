// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"encoding/json"
	"strings"
	"testing"
)

const peersText = `
interfaces:
  - {label: OUT-0001, addresses: [192.0.2.1/24]}
virtual_routers: [{name: VR-01}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01}
  - {id: 2, virtual_router: VR-01}
vpn_connections:
  - name: site-b
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: [203.0.113.10, vpn.example.net, 198.51.100.20]
    peer_id: {type: fqdn, value: vpn.example.net}
    auth: {local: {method: psk}, peer: {method: psk}, psk: first-secret-key}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0001
  - name: site-c
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 203.0.113.30
    auth: {local: {method: psk}, peer: {method: psk}, psk: second-secret-key}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0002
`

// A peer with several connections to the internet has an address for each
// (D300): the first is where the gateway starts; one address is written as
// a value, as before.
func TestSeveralPeerAddresses(t *testing.T) {
	c, err := Parse([]byte(peersText))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	b := &c.VPNConnections[0]
	if len(b.PeerAddresses) != 3 || b.PeerAddresses.First() != "203.0.113.10" {
		t.Fatalf("%v", b.PeerAddresses)
	}
	out, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "peer_address: 203.0.113.30\n") {
		t.Fatalf("one address is not written as a value:\n%s", text)
	}
	again, err := Parse(out)
	if err != nil || len(again.VPNConnections[0].PeerAddresses) != 3 || again.VPNConnections[0].PeerAddresses[2] != "198.51.100.20" {
		t.Fatalf("not read back the same: %v\n%s", err, text)
	}
}

func TestPeerAddressesThatAreRefused(t *testing.T) {
	for change, want := range map[string]string{
		"    peer_id: {type: fqdn, value: vpn.example.net}\n|":                                          "a peer with more than one address must have a peer ID",
		"vpn.example.net, 198.51.100.20]|vpn.example.net, 198.51.100.20, 198.51.100.21, 198.51.100.22]": "a peer can have up to 4 addresses",
		"vpn.example.net, 198.51.100.20]|vpn.example.net, 203.0.113.10]":                                "the peer address 203.0.113.10 is given two times",
		"vpn.example.net, 198.51.100.20]|vpn.example.net, \"2001:db8::20\"]":                            "the peer address 2001:db8::20 is IPv6, but the local address is IPv4",
		"vpn.example.net, 198.51.100.20]|vpn.example.net, not_an_address]":                              "peer address \"not_an_address\" is not an IP address",
		"peer_address: [203.0.113.10, vpn.example.net, 198.51.100.20]|peer_address: []":                 "no peer address",
	} {
		old, new, _ := strings.Cut(change, "|")
		text := strings.Replace(peersText, old, new, 1)
		if text == peersText {
			t.Fatalf("%q changes nothing", change)
		}
		c, err := Parse([]byte(text))
		if err != nil {
			t.Fatalf("%q: %v", change, err)
		}
		if ps := said(c); !strings.Contains(ps, want) {
			t.Errorf("%q: want %q in:\n%s", change, want, ps)
		}
	}
	// Two VPN Connections with the same ends cannot be told apart, whichever
	// of the peer's addresses they share (D99).
	text := strings.Replace(peersText, "peer_address: 203.0.113.30\n", "peer_address: 198.51.100.20\n    peer_id: {type: fqdn, value: vpn.example.net}\n", 1)
	c, _ := Parse([]byte(text))
	if ps := said(c); !strings.Contains(ps, "VPN Connection site-c: this connection has the same Outside interface, local address, peer address and IDs as VPN Connection site-b") {
		t.Errorf("a shared second address is not seen:\n%s", ps)
	}
	// Another peer ID tells them apart.
	c, _ = Parse([]byte(strings.Replace(text, "value: vpn.example.net}\n    auth: {local: {method: psk}, peer: {method: psk}, psk: second", "value: other.example.net}\n    auth: {local: {method: psk}, peer: {method: psk}, psk: second", 1)))
	if ps := said(c); ps != "" {
		t.Errorf("%s", ps)
	}
}

// The API carries one address as a string, as before the list, and several
// as an array (D300).
func TestPeerAddressesInJSON(t *testing.T) {
	for _, tc := range []struct {
		p    PeerAddrs
		json string
	}{{PeerAddrs{"192.0.2.3"}, `"192.0.2.3"`}, {PeerAddrs{"192.0.2.3", "gw.example.net"}, `["192.0.2.3","gw.example.net"]`}, {nil, `""`}} {
		b, err := json.Marshal(tc.p)
		if err != nil || string(b) != tc.json {
			t.Errorf("%v: %s %v", tc.p, b, err)
		}
		var back PeerAddrs
		if err := json.Unmarshal(b, &back); err != nil || len(back) != len(tc.p) {
			t.Errorf("%s: %v %v", b, back, err)
		}
	}
	var p PeerAddrs
	if err := json.Unmarshal([]byte(`{"a":1}`), &p); err == nil {
		t.Error("an object was taken")
	}
}

// Both sides by pre-shared key, one key or a key for each direction, or
// both by certificate (D301).
func TestAuthentication(t *testing.T) {
	two := strings.Replace(peersText, "psk: first-secret-key}", "psk: first-secret-key, peer_psk: the-peers-own-key}", 1)
	c, err := Parse([]byte(two))
	if err != nil {
		t.Fatal(err)
	}
	if ps := said(c); ps != "" {
		t.Fatalf("%s", ps)
	}
	// Neither key is shown, and both come back from what is in force.
	red := c.Redact()
	if b, _ := red.Marshal(); strings.Contains(string(b), "the-peers-own-key") || strings.Contains(string(b), "first-secret-key") {
		t.Fatalf("%s", b)
	}
	if missing := red.RestoreSecrets(c); len(missing) != 0 || red.VPNConnections[0].Auth.PeerPSK != "the-peers-own-key" {
		t.Fatalf("%v %q", missing, red.VPNConnections[0].Auth.PeerPSK)
	}
	lost := c.Redact()
	if missing := lost.RestoreSecrets(); len(missing) != 3 || !strings.Contains(strings.Join(missing, "\n"), "site-b: type the pre-shared key that the peer sends") {
		t.Fatalf("%v", missing)
	}
	// Two that are the same are refused where both are typed, and nowhere
	// else: a check of the whole configuration would say whether the one
	// that is typed is the other, which is stored (F57, D363).
	same, err := Parse([]byte(strings.Replace(two, "peer_psk: the-peers-own-key", "peer_psk: first-secret-key", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if got := same.SameTypedSecrets(); len(got) != 1 || !strings.Contains(got[0], "site-b: the two pre-shared keys are the same") {
		t.Errorf("typed alike: %v", got)
	}
	if ps := said(same); strings.Contains(ps, "the same") {
		t.Errorf("the check of the configuration tells: %s", ps)
	}
	if got := append(c.SameTypedSecrets(), c.Redact().SameTypedSecrets()...); len(got) != 0 {
		t.Errorf("two keys, and two placeholders: %v", got)
	}
	for change, want := range map[string]string{
		"peer_psk: the-peers-own-key}|peer_psk: short}":                                  "the pre-shared key that the peer sends must have at least 8 characters",
		"peer: {method: psk}, psk: first|peer: {method: certificate, ca: x}, psk: first": "the two sides must use the same authentication method",
		"    ike_profile: p1-Roswell-Default\n    ipsec_profile: p2-Roswell-Default\n    tunnel_interface: TUN-0001|    ike_profile: v0\n    ipsec_profile: p2-Roswell-Default\n    tunnel_interface: TUN-0001": "is possible only with an IKE Crypto Profile of IKEv2 only",
	} {
		old, new, _ := strings.Cut(change, "|")
		text := strings.Replace(two, old, new, 1)
		if text == two {
			t.Fatalf("%q changes nothing", change)
		}
		text = strings.Replace(text, "vpn_connections:", "ike_profiles:\n  - {name: v0, version: 0, encryption: [aes256], integrity: [sha256], dh: [ecp256], lifetime: 8h}\nvpn_connections:", 1)
		c, err := Parse([]byte(text))
		if err != nil {
			t.Fatalf("%q: %v", change, err)
		}
		if ps := said(c); !strings.Contains(ps, want) {
			t.Errorf("%q: want %q in:\n%s", change, want, ps)
		}
	}
}
