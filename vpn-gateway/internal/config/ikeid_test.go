// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/model"
)

func TestIKEIdentities(t *testing.T) {
	for _, ok := range []model.ID{{}, {Type: "dn"}, {Type: "fqdn", Value: "gw1.example.net"}, {Type: "ipv4", Value: "192.0.2.1"},
		{Type: "ipv6", Value: "2001:db8::1"}, {Type: "email", Value: "gw1@example.net"}, {Type: "dn", Value: "C=US, O=Example, CN=gw1"},
		{Type: "keyid", Value: "0a1b2c"}, {Value: "peer.example.net"}} {
		if msg := CheckIKEID(ok); msg != "" {
			t.Errorf("%+v refused: %s", ok, msg)
		}
	}
	for _, bad := range []model.ID{{Type: "fqdn", Value: "a\nb"}, {Type: "dn", Value: `CN=a"b`}, {Value: "a{b"}, {Value: "a}b"}, {Value: "a#b"},
		{Value: `a\b`}, {Type: "ipv4", Value: "2001:db8::1"}, {Type: "ipv6", Value: "192.0.2.1"}, {Type: "email", Value: "nobody"},
		{Type: "dn", Value: "gw1"}, {Type: "fqdn", Value: "a b"}, {Type: "other", Value: "x"}, {Value: " x"}, {Value: strings.Repeat("a", MaxIKEID+1)}} {
		if CheckIKEID(bad) == "" {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestValidateRefusesABadIdentity(t *testing.T) {
	c := parse(t, good)
	if len(c.VPNConnections) == 0 {
		t.Fatal("no VPN Connection in the example")
	}
	c.VPNConnections[0].PeerID = model.ID{Type: "fqdn", Value: "peer.example\n}\nevil {"}
	found := false
	for _, p := range c.Validate() {
		found = found || strings.Contains(p.String(), "Peer ID")
	}
	if !found {
		t.Fatalf("not refused: %v", c.Validate())
	}
}
