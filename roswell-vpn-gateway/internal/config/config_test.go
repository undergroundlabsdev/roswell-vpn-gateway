// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"roswell-vpn-gateway/internal/bgpopt"
	"strings"
	"testing"
)

const good = `
schema_version: 1
interfaces:
  - label: OUT-0001
    addresses: [192.0.2.1/24, 192.0.2.9/24, "2001:db8::1/64"]
    gateways: [192.0.2.254]
  - label: IN-0001
    virtual_router: VR-01
    addresses: [10.201.20.1/24]
virtual_routers:
  - name: VR-01
    static_routes:
      - {destination: 10.203.10.0/24, next_hop: interface, interface: TUN-0001}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01}
vpn_connections:
  - name: site-b
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.3
    auth: {local: {method: psk}, peer: {method: psk}, psk: correct-horse-battery}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0001
`

func parse(t *testing.T, y string) *Config {
	t.Helper()
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func text(ps []Problem) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return strings.Join(s, "\n")
}

func TestGoodConfiguration(t *testing.T) {
	c := parse(t, good)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("problems:\n%s", text(ps))
	}
	if c.UsedBy("TUN-0001") == nil || c.UsedBy("TUN-0002") != nil {
		t.Fatal("TUN-0001 is used, TUN-0002 is unused")
	}
	if c.VPNConnections[0].Family() != FamilyIPv4 {
		t.Fatal("IPv4 is the preselected proxy ID family")
	}
	out, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if again := parse(t, string(out)); len(again.Validate()) != 0 || len(again.VPNConnections) != 1 {
		t.Fatal("the configuration does not survive writing and reading")
	}
}

func TestEmptyConfigurationIsValid(t *testing.T) {
	if ps := New().Validate(); len(ps) != 0 {
		t.Fatalf("problems:\n%s", text(ps))
	}
}

func TestUnknownFieldIsRefused(t *testing.T) {
	if _, err := Parse([]byte("interfaces:\n  - label: OUT-0001\n    adresses: [192.0.2.1/24]\n")); err == nil {
		t.Fatal("a misspelt field was ignored")
	}
}

func TestLabels(t *testing.T) {
	for _, ok := range []string{"OUT-0001", "OUT-0099", "OUT-0100", "OUT-0998"} {
		if _, is := OutsideNumber(ok); !is {
			t.Errorf("%s refused", ok)
		}
	}
	// Four digits, always (D202): the forms of before are no labels.
	for _, bad := range []string{"OUT-1", "OUT-01", "OUT-100", "OUT-0000", "OUT-0999", "OUT-1000", "OUT-00100", "out-0001", "OUT-0001.606"} {
		if _, is := OutsideNumber(bad); is {
			t.Errorf("%s accepted", bad)
		}
	}
	for s, want := range map[string]int{"TUN-0001": 1, "TUN-0010": 10, "TUN-9999": 9999} {
		if n, ok := TunnelNumber(s); !ok || n != want {
			t.Errorf("%s -> %d %v", s, n, ok)
		}
	}
	for _, bad := range []string{"TUN-1", "TUN-01", "TUN-123", "TUN-12345", "TUN-0000"} {
		if _, ok := TunnelNumber(bad); ok {
			t.Errorf("%s accepted", bad)
		}
	}
	if (TunnelInterface{ID: 7}).Label() != "TUN-0007" || (TunnelInterface{ID: 1234}).Label() != "TUN-1234" {
		t.Error("tunnel labels")
	}
}

func TestProblems(t *testing.T) {
	cases := map[string]struct{ from, to, want string }{
		"local address not on the interface": {"local_address: 192.0.2.1", "local_address: 192.0.2.77", "is not an address of OUT-0001"},
		"second address of the interface":    {"local_address: 192.0.2.1", "local_address: 192.0.2.9", ""},
		"unknown outside interface":          {"outside_interface: OUT-0001", "outside_interface: OUT-0002", "does not exist"},
		"peer of the other family":           {"peer_address: 192.0.2.3", "peer_address: 2001:db8::3", "The two addresses must be of the same family"},
		"peer host name":                     {"peer_address: 192.0.2.3", "peer_address: vpn.example.com", ""},
		"peer neither address nor name":      {"peer_address: 192.0.2.3", "peer_address: 192.0.2", "not an IP address, a host name or an address object"},
		"peer single label":                  {"peer_address: 192.0.2.3", "peer_address: gateway", "not an IP address, a host name or an address object"},
		"unknown profile":                    {"p1-Roswell-Default", "nope", "IKE Crypto Profile"},
		"short key":                          {"correct-horse-battery", "short", "at least 8 characters"},
		"certificate without a name":         {"local: {method: psk}", "local: {method: certificate}", "give the name of the certificate of this gateway"},
		"peer certificate without a CA":      {"peer: {method: psk}", "peer: {method: certificate}", "give a trusted CA or the certificate of the peer"},
		"unknown method":                     {"peer: {method: psk}", "peer: {method: eap}", "must be psk or certificate"},
		"certificates on both sides":         {"{local: {method: psk}, peer: {method: psk}, psk: correct-horse-battery}", "{local: {method: certificate, cert: gw1}, peer: {method: certificate, ca: lab-ca}}", ""},
		"unknown tunnel interface":           {"tunnel_interface: TUN-0001", "tunnel_interface: TUN-0009", "does not exist"},
		"inside without a virtual router":    {"    virtual_router: VR-01\n    addresses: [10.201.20.1/24]", "    addresses: [10.201.20.1/24]", "Virtual Router \"\" does not exist"},
		"gateway off the network":            {"gateways: [192.0.2.254]", "gateways: [198.51.100.1]", "not in a network of this interface"},
		"address used twice":                 {"[10.201.20.1/24]", "[192.0.2.1/24]", "is already on"},
		"route through a foreign interface":  {"interface: TUN-0001}", "interface: OUT-0001}", "not an interface of this Virtual Router"},
		"route with host bits":               {"destination: 10.203.10.0/24", "destination: 10.203.10.5/24", "Did you mean 10.203.10.0/24?"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(good, c.from) {
				t.Fatalf("test is stale: %q not in the base configuration", c.from)
			}
			ps := parse(t, strings.Replace(good, c.from, c.to, 1)).Validate()
			if c.want == "" {
				if len(ps) != 0 {
					t.Fatalf("problems:\n%s", text(ps))
				}
				return
			}
			if !strings.Contains(text(ps), c.want) {
				t.Fatalf("problems:\n%s\nwant one mentioning %q", text(ps), c.want)
			}
		})
	}
}

const second = `
  - name: site-b-2
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.3
    auth: {local: {method: psk}, peer: {method: psk}, psk: another-long-secret}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0002
`

func TestTwoConnectionsToOnePeer(t *testing.T) {
	// The same ends: refused (D99).
	ps := parse(t, good+second).Validate()
	if !strings.Contains(text(ps), "same Outside interface, local address, peer address and IDs") {
		t.Fatalf("problems:\n%s", text(ps))
	}
	// A second Local Address on the Outside interface makes it possible (D103).
	if ps := parse(t, good+strings.Replace(second, "local_address: 192.0.2.1", "local_address: 192.0.2.9", 1)).Validate(); len(ps) != 0 {
		t.Fatalf("problems:\n%s", text(ps))
	}
	// So does a different ID.
	if ps := parse(t, good+strings.Replace(second, "    tunnel_interface: TUN-0002", "    tunnel_interface: TUN-0002\n    local_id: {type: fqdn, value: second.example.com}", 1)).Validate(); len(ps) != 0 {
		t.Fatalf("problems:\n%s", text(ps))
	}
	// A disabled one is not in charon and does not clash.
	if ps := parse(t, good+strings.Replace(second, "    tunnel_interface: TUN-0002", "    tunnel_interface: TUN-0002\n    enabled: false", 1)).Validate(); len(ps) != 0 {
		t.Fatalf("problems:\n%s", text(ps))
	}
	// One Tunnel Interface, one VPN Connection.
	ps = parse(t, good+strings.Replace(strings.Replace(second, "TUN-0002", "TUN-0001", 1), "192.0.2.1", "192.0.2.9", 1)).Validate()
	if !strings.Contains(text(ps), "already used by VPN Connection site-b") {
		t.Fatalf("problems:\n%s", text(ps))
	}
}

func TestProxyIDFamily(t *testing.T) {
	base := strings.Replace(good, "    tunnel_interface: TUN-0001", "    tunnel_interface: TUN-0001\n    proxy_id_family: FAM\n    proxy_id_local: [LOCAL]", 1)
	set := func(fam, local string) []Problem {
		return parse(t, strings.NewReplacer("FAM", fam, "LOCAL", local).Replace(base)).Validate()
	}
	if ps := set("ipv4", "10.0.0.0/8"); len(ps) != 0 {
		t.Fatalf("problems:\n%s", text(ps))
	}
	if ps := set("both", `"2001:db8:1::/48"`); len(ps) != 0 {
		t.Fatalf("problems:\n%s", text(ps))
	}
	if ps := set("ipv4", `"2001:db8:1::/48"`); !strings.Contains(text(ps), "does not match the proxy ID address family ipv4") {
		t.Fatalf("problems:\n%s", text(ps))
	}
	if ps := set("ipv6", "10.0.0.0/8"); !strings.Contains(text(ps), "does not match the proxy ID address family ipv6") {
		t.Fatalf("problems:\n%s", text(ps))
	}
	if ps := set("dual", "10.0.0.0/8"); !strings.Contains(text(ps), "must be ipv4, ipv6 or both") {
		t.Fatalf("problems:\n%s", text(ps))
	}
}

func TestHostNames(t *testing.T) {
	for _, ok := range []string{"vpn.example.com", "a-b.example.co.uk", "vpn.example.com.", "x1.y2.example"} {
		if !IsHostName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"192.0.2.3", "192.0.2", "host", "-a.example.com", "a..example.com", "vpn.example.1com", "under_score.example.com", "2001:db8::1"} {
		if IsHostName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestInterfaceLabels(t *testing.T) {
	for label, want := range map[string]Ref{
		"OUT-0001": {Outside: true, Number: 1},
		"IN-0004":  {Number: 4},
		"OUT-0998": {Outside: true, Number: 998},
		"IN-2011":  {Number: 2011},
		"IN-9999":  {Number: 9999},
	} {
		got, ok := ParseInterface(label)
		if !ok || got != want {
			t.Errorf("%s -> %+v %v, want %+v", label, got, ok, want)
		}
	}
	// A label says nothing of a VLAN any more (D201).
	for _, bad := range []string{"OUT-1", "OUT-01", "IN-04", "OUT-0000", "OUT-0999", "IN-10000", "IN-00100", "OUT-0001.606", "IN-0004.2011", "IN-0001.", "TUN-0001"} {
		if _, ok := ParseInterface(bad); ok {
			t.Errorf("%s accepted", bad)
		}
	}
	if r, _ := ParseInterface("IN-2011"); r.Parent() != "IN-2011" {
		t.Errorf("parent %q", r.Parent())
	}
}

func TestVLANsAndLoopbacks(t *testing.T) {
	y := strings.Replace(good, "virtual_routers:\n  - name: VR-01", `  - label: IN-2011
    virtual_router: VR-07
    addresses: [10.7.0.1/24]
  - label: OUT-0606
    addresses: [198.51.100.1/24]
    gateways: [198.51.100.254]
loopbacks:
  - {id: 1, virtual_router: VR-01, addresses: [10.255.0.1/32]}
virtual_routers:
  - name: VR-07
  - name: VR-01`, 1)
	if !strings.Contains(y, "VR-07") {
		t.Fatal("test is stale")
	}
	c := parse(t, y)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("problems:\n%s", text(ps))
	}
	// A VPN Connection may end on any Outside interface.
	y2 := strings.Replace(strings.Replace(y, "outside_interface: OUT-0001", "outside_interface: OUT-0606", 1), "local_address: 192.0.2.1", "local_address: 198.51.100.1", 1)
	y2 = strings.Replace(y2, "peer_address: 192.0.2.3", "peer_address: 198.51.100.9", 1)
	if ps := parse(t, y2).Validate(); len(ps) != 0 {
		t.Fatalf("problems:\n%s", text(ps))
	}
	// A loopback in a Virtual Router that does not exist.
	if ps := parse(t, strings.Replace(y, "{id: 1, virtual_router: VR-01, addresses: [10.255.0.1/32]}", "{id: 1, virtual_router: VR-09}", 1)).Validate(); !strings.Contains(text(ps), "loopback LO-0001") {
		t.Fatalf("problems:\n%s", text(ps))
	}
}

func TestPreSharedKeysAreNeverShown(t *testing.T) {
	c := parse(t, good+second)
	shown := c.Redact()
	out, _ := shown.Marshal()
	if strings.Contains(string(out), "correct-horse-battery") || strings.Contains(string(out), "another-long-secret") {
		t.Fatalf("a key is in what is shown:\n%s", out)
	}
	if c.VPNConnections[0].Auth.PSK != "correct-horse-battery" {
		t.Fatal("redacting changed the real configuration")
	}
	// The admin edits what was shown and sends it back: the keys return.
	edited := parse(t, strings.Replace(string(out), "peer_address: 192.0.2.3", "comment: edited\n    peer_address: 192.0.2.3", 1))
	if missing := edited.RestoreSecrets(c); len(missing) != 0 {
		t.Fatalf("missing %v", missing)
	}
	if edited.VPNConnections[0].Auth.PSK != "correct-horse-battery" || edited.VPNConnections[1].Auth.PSK != "another-long-secret" {
		t.Fatal("keys not restored")
	}
	// A new VPN Connection left with the placeholder has no key to restore.
	edited = parse(t, strings.Replace(string(out), "name: site-b-2", "name: brand-new", 1))
	if missing := edited.RestoreSecrets(c); len(missing) != 1 || !strings.HasPrefix(missing[0], "VPN Connection brand-new: type its pre-shared key") {
		t.Fatalf("missing %v", missing)
	}
	// A key the admin typed is kept as typed.
	edited = parse(t, strings.Replace(string(out), "psk: '********'", "psk: a-freshly-typed-key", 1))
	edited.RestoreSecrets(c)
	if edited.VPNConnections[0].Auth.PSK != "a-freshly-typed-key" {
		t.Fatalf("a new key was overwritten: %q (shown: %s)", edited.VPNConnections[0].Auth.PSK, out)
	}
}

func TestAdminNetworks(t *testing.T) {
	if ps := parse(t, good+"management:\n  admin_networks: [172.30.0.0/16, \"fd00::/8\"]\n").Validate(); len(ps) != 0 {
		t.Fatalf("problems:\n%s", text(ps))
	}
	if ps := parse(t, good+"management:\n  admin_networks: [172.30.103.5/16]\n").Validate(); !strings.Contains(text(ps), "Did you mean 172.30.0.0/16?") {
		t.Fatalf("problems:\n%s", text(ps))
	}
	if ps := parse(t, good+"management:\n  admin_networks: [everyone]\n").Validate(); !strings.Contains(text(ps), "is not a network") {
		t.Fatalf("problems:\n%s", text(ps))
	}
}

func TestNATRules(t *testing.T) {
	with := func(rules string) []Problem {
		return parse(t, strings.Replace(good, "    static_routes:", "    nat:\n"+rules+"    static_routes:", 1)).Validate()
	}
	ok := `      - {name: ours, type: static, interface: TUN-0001, real: 10.201.20.0/24, seen_as: 172.16.20.0/24}
      - {name: theirs, type: static, interface: TUN-0001, side: peer, real: 10.201.20.0/24, seen_as: 172.16.30.0/24}
      - {name: v6, type: static, interface: TUN-0001, real: "fd00:1::/64", seen_as: "2001:db8:1::/64"}
      - {name: hide, type: port, interface: TUN-0001, real: 10.50.0.0/16, seen_as: 169.254.1.1}
`
	// These are written the way they were before D164, in the Virtual
	// Router with the interface named: reading moves them to the VPN
	// Connection of that Tunnel Interface.
	if ps := with(ok); len(ps) != 0 {
		t.Fatalf("good rules refused: %v", ps)
	}
	moved := parse(t, strings.Replace(good, "    static_routes:", "    nat:\n"+ok+"    static_routes:", 1))
	if len(moved.VirtualRouters[0].NAT) != 0 || len(moved.VPNConnections[0].NAT) != 4 || moved.VPNConnections[0].NAT[0].Interface != "" {
		t.Fatalf("the rules were not moved to the VPN Connection: %+v", moved.VPNConnections[0].NAT)
	}
	if placed := moved.NATOf("VR-01"); len(placed) != 4 || placed[0].Interface != "TUN-0001" || placed[0].VPN != "site-b" {
		t.Fatalf("%+v", placed)
	}
	// Written out, they are under the VPN Connection, without an interface,
	// and read back the same.
	written, err := moved.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	vpnPart := string(written)[strings.Index(string(written), "vpn_connections:"):]
	if !strings.Contains(vpnPart, "nat:") || strings.Contains(vpnPart, "interface: TUN-0001\n      ") || strings.Contains(string(written)[:strings.Index(string(written), "vpn_connections:")], "nat:") {
		t.Errorf("written:\n%s", written)
	}
	if again := parse(t, string(written)); len(again.VPNConnections[0].NAT) != 4 || len(again.Validate()) != 0 {
		t.Errorf("read back: %+v %v", again.VPNConnections[0].NAT, again.Validate())
	}
	// A rule that is not on the Tunnel Interface of a VPN Connection has
	// nowhere to go: it stays, and the commit says what to do.
	for _, rule := range []string{
		`{name: lan, type: static, interface: IN-0001, real: 10.60.0.0/24, seen_as: 10.61.0.0/24}`,
		`{name: t2, type: static, interface: TUN-0002, real: 10.60.0.0/24, seen_as: 10.61.0.0/24}`,
	} {
		ps := with("      - " + rule + "\n")
		if len(ps) != 1 || !strings.Contains(ps[0].String(), "which is not the Tunnel Interface of a VPN Connection") {
			t.Errorf("%s: %v", rule, ps)
		}
	}
	for rule, want := range map[string]string{
		`{name: a, type: static, interface: TUN-0001, real: 10.1.0.0/24, seen_as: 172.16.0.0/16}`:        "must have the same size",
		`{name: a, type: static, interface: TUN-0001, real: 10.1.0.0/24, seen_as: "fd00::/24"}`:          "different address families",
		`{name: a, type: static, interface: TUN-0001, real: 10.1.0.5/24, seen_as: 172.16.1.0/24}`:        "Did you mean 10.1.0.0/24?",
		`{name: a, type: static, interface: TUN-0001, real: 10.1.0.0/24, seen_as: 10.1.0.0/24}`:          "The rule has no effect",
		`{name: a, type: static, interface: TUN-0009, real: 10.1.0.0/24, seen_as: 172.16.1.0/24}`:        "which is not the Tunnel Interface of a VPN Connection",
		`{name: a, type: static, interface: OUT-0001, real: 10.1.0.0/24, seen_as: 172.16.1.0/24}`:        "which is not the Tunnel Interface of a VPN Connection",
		`{name: a, type: static, interface: TUN-0001, side: up, real: 10.1.0.0/24, seen_as: 1.0.0.0/24}`: "side must be local or peer",
		`{name: a, type: port, interface: TUN-0001, real: 10.1.0.0/24, seen_as: 172.16.1.0/24}`:          "hides the network behind one address",
		`{name: a, type: port, interface: TUN-0001, side: peer, real: 10.1.0.0/24, seen_as: 172.16.1.1}`: "Remove the side",
		`{name: a, type: masq, interface: TUN-0001, real: 10.1.0.0/24, seen_as: 172.16.1.1}`:             "type must be static or port",
		`{name: "a b", type: static, interface: TUN-0001, real: 10.1.0.0/24, seen_as: 172.16.1.0/24}`:    "It can have letters, digits, dots, dashes and underscores",
	} {
		ps := with("      - " + rule + "\n")
		found := false
		for _, p := range ps {
			found = found || strings.Contains(p.String(), want)
		}
		if !found {
			t.Errorf("%s\n  wanted %q, got %v", rule, want, ps)
		}
	}
	// Two rules on one interface must not claim the same addresses.
	ps := with(`      - {name: a, type: static, interface: TUN-0001, real: 10.1.0.0/24, seen_as: 172.16.1.0/24}
      - {name: b, type: static, interface: TUN-0001, real: 10.1.0.0/25, seen_as: 172.16.2.0/25}
      - {name: c, type: static, interface: TUN-0001, real: 10.2.0.0/24, seen_as: 172.16.1.0/24}
      - {name: d, type: port, interface: TUN-0001, real: 10.0.0.0/8, seen_as: 169.254.1.1}
      - {name: a, type: static, interface: TUN-0001, real: 10.9.0.0/24, seen_as: 172.16.9.0/24}
`)
	text := ""
	for _, p := range ps {
		text += p.String() + "\n"
	}
	for _, want := range []string{"NAT rule b: its real network overlaps the real network of rule a", "NAT rule c: its \"seen as\" network overlaps the \"seen as\" network of rule a",
		"NAT rule d: its real network overlaps", "NAT rule a: this name is defined two times"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}

const withBGP = `
interfaces:
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      router_id: 10.255.0.1
      networks: [10.201.20.0/24]
      redistribute: [connected, static]
      neighbors:
        - {address: 169.254.1.2, remote_as: 64512, bfd: true, password: s3cret-md5, description: AWS tunnel 1}
        - {address: "fd00:ffff:1::2", remote_as: 64512, address_families: [ipv6]}
        - {address: 10.99.0.1, remote_as: 65001, multihop: 3, update_source: LO-0001, keepalive: 10, hold: 30, max_prefix: 1000}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30, "fd00:ffff:1::1/64"]}
  - {id: 2, virtual_router: VR-01}
loopbacks:
  - {id: 1, virtual_router: VR-01, addresses: [10.255.0.1/32]}
`

func TestBGP(t *testing.T) {
	if ps := parse(t, withBGP).Validate(); len(ps) != 0 {
		t.Fatalf("a good BGP configuration is refused: %v", ps)
	}
	for change, want := range map[string]string{
		"asn: 65001|asn: 0":                                     "Set Local AS (1 to 4294967295)",
		"router_id: 10.255.0.1|router_id: one":                  "must have the format of an IPv4 address",
		"networks: [10.201.20.0/24]|networks: [10.201.20.5/24]": "Did you mean 10.201.20.0/24?",
		"[connected, static]|[connected, rip]":                  "redistribute accepts connected, static, ospf, kernel and local",
		"remote_as: 64512, bfd|remote_as: 0, bfd":               "set Remote AS (1 to 4294967295) or Remote AS Type",
		// D63: BGP over a Tunnel Interface needs a tunnel IP.
		"addresses: [169.254.1.1/30, \"fd00:ffff:1::1/64\"]|addresses: []": "For BGP, a Tunnel Interface must have a tunnel IP",
		"address: 169.254.1.2,|address: 169.254.1.1,":                      "is an address of this gateway on TUN-0001",
		"address: 169.254.1.2,|address: 169.254.9.2,":                      "is not in a network of an interface of this Virtual Router",
		"update_source: LO-0001|update_source: LO-0009":                    "is not an interface of this Virtual Router",
		"keepalive: 10, hold: 30|keepalive: 20, hold: 30":                  "at least three times Keepalive",
		"keepalive: 10, hold: 30|keepalive: 10":                            "together, or set neither of them",
		"password: s3cret-md5|password: \"two words\"":                     "no spaces",
		"address_families: [ipv6]|address_families: [ipx]":                 "the address family must be ipv4 or ipv6",
		"address: 10.99.0.1,|address: 169.254.1.2,":                        "this name is defined two times",
	} {
		from, to, _ := strings.Cut(change, "|")
		if !strings.Contains(withBGP, from) {
			t.Fatalf("the test text lacks %q", from)
		}
		ps := parse(t, strings.Replace(withBGP, from, to, 1)).Validate()
		found := false
		for _, p := range ps {
			found = found || strings.Contains(p.String(), want)
		}
		if !found {
			t.Errorf("%s\n  wanted %q, got %v", to, want, ps)
		}
	}
}

// A BGP neighbor at an address of this gateway in its Virtual Router is
// refused, with multihop too (F42): the routing daemon refuses the
// neighbor, and then writes each later line of it into the journal, the
// password line in clear. An address of the other member, or of another
// Virtual Router, is a different router there.
func TestBGPNeighborAtAnOwnAddress(t *testing.T) {
	const want = "A BGP neighbor must be a different router"
	cluster := withBGP + "cluster_addresses:\n  interfaces:\n    - {label: IN-0001, addresses: [10.201.20.9/24]}\n"
	for _, tc := range []struct{ text, from, to, addr string }{
		{withBGP, "address: 10.99.0.1,", "address: 10.201.20.1,", "10.201.20.1 is an address of this gateway on IN-0001"},
		{withBGP, "address: 10.99.0.1,", "address: 10.255.0.1,", "10.255.0.1 is an address of this gateway on LO-0001"},
		{withBGP, "address: 10.99.0.1,", "address: 169.254.1.1,", "169.254.1.1 is an address of this gateway on TUN-0001"},
		{withBGP, `address: "fd00:ffff:1::2"`, `address: "fd00:ffff:1::1"`, "fd00:ffff:1::1 is an address of this gateway on TUN-0001"},
		{cluster, "address: 10.99.0.1,", "address: 10.201.20.9,", "10.201.20.9 is a cluster address on IN-0001"},
	} {
		if !strings.Contains(tc.text, tc.from) {
			t.Fatalf("the test text lacks %q", tc.from)
		}
		ps := parse(t, strings.Replace(tc.text, tc.from, tc.to, 1)).Validate()
		found := false
		for _, p := range ps {
			found = found || (strings.Contains(p.String(), tc.addr) && strings.Contains(p.String(), want))
			if strings.Contains(p.String(), "is not in a network of an interface") {
				t.Errorf("%s: an own address is also told as off the link: %v", tc.to, p)
			}
		}
		if !found {
			t.Errorf("%s\n  wanted %q, got %v", tc.to, tc.addr+" ... "+want, ps)
		}
	}
	// Another Virtual Router's address is another router for BGP here.
	other := strings.Replace(withBGP, "interfaces:\n  - {label: IN-0001", "interfaces:\n  - {label: IN-0002, virtual_router: VR-02, addresses: [10.202.20.1/24]}\n  - {label: IN-0001", 1)
	other = strings.Replace(other, "virtual_routers:\n", "virtual_routers:\n  - name: VR-02\n", 1)
	other = strings.Replace(other, "address: 10.99.0.1,", "address: 10.202.20.1,", 1)
	if ps := parse(t, other).Validate(); len(ps) != 0 {
		t.Errorf("a neighbor at an address of another Virtual Router is refused: %v", ps)
	}

	// In a cluster: each member's BGP is checked against its own
	// addresses, also when the other member's section is changed here.
	const neighbor2 = "neighbors: [{address: 169.254.2.2, remote_as: 65003, password: gw2-secret}]"
	if !strings.Contains(twoGateways, neighbor2) {
		t.Fatal("the fixture lacks gw2's neighbor")
	}
	text := strings.Replace(twoGateways, neighbor2, "neighbors: [{address: 10.201.20.2, remote_as: 65003, multihop: 2, password: gw2-secret}]", 1)
	a, err := ParseFor([]byte(text), gw1, "roswell-gw1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range a.ValidateAll() {
		found = found || (strings.Contains(p.String(), "Gateway roswell-gw2") && strings.Contains(p.String(), "10.201.20.2 is an address of this gateway on IN-0001"))
	}
	if !found {
		t.Errorf("gw2's neighbor at gw2's own address is not refused on gw1: %v", a.ValidateAll())
	}
	// gw1's neighbor at gw2's address is BGP between the members.
	const neighbor1 = "neighbors: [{address: 169.254.1.2, remote_as: 65003, password: gw1-secret}]"
	text = strings.Replace(twoGateways, neighbor1, "neighbors: [{address: 10.201.20.2, remote_as: 65001, password: gw1-secret}]", 1)
	if text == twoGateways {
		t.Fatal("the fixture lacks gw1's neighbor")
	}
	if a, err = ParseFor([]byte(text), gw1, "roswell-gw1"); err != nil {
		t.Fatal(err)
	}
	if ps := a.ValidateAll(); len(ps) != 0 {
		t.Errorf("a neighbor at the other member's address is refused: %v", ps)
	}
}

// BGP that is switched off is configured in full and may still lack its
// AS number (D210).
func TestBGPSwitchedOff(t *testing.T) {
	off := strings.Replace(withBGP, "asn: 65001", "enabled: false\n      asn: 0", 1)
	if off == withBGP {
		t.Fatal("the fixture has no asn: 65001")
	}
	c := parse(t, off)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("BGP switched off and without an AS number is refused: %v", ps)
	}
	for _, v := range c.VirtualRouters {
		if v.BGP != nil && v.BGP.IsEnabled() {
			t.Error("enabled: false is not read")
		}
	}
	var none *BGP
	if none.IsEnabled() {
		t.Error("no BGP counts as enabled")
	}
}

// Peer groups, aggregates and the settings of the
// table (D211): what is written before D211 is read into the families,
// and what the routing daemon would refuse is refused here.
func TestBGPOfD211(t *testing.T) {
	const yml = `
interfaces:
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
route_maps:
  - {name: RM, rules: [{action: permit}]}
bfd_profiles:
  - {name: FAST, options: {detect_multiplier: 3, receive_interval: 100, transmit_interval: 100}}
bgp_peer_profiles:
  - name: SPOKES
    bfd: true
    options: {remote_as_type: external, bfd_profile: FAST}
    ipv4: {activate: true, max_prefix: 100, send_community: both}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      networks: [10.201.20.0/24, {prefix: 10.201.30.0/24, enabled: false, route_map: RM, backdoor: true}]
      aggregates: [{prefix: 10.201.0.0/16, summary_only: true}]
      options: {bestpath_compare_routerid: true, minimum_holdtime: 9, log_neighbor_changes: false}
      ipv4: {distance_external: 30, distance_internal: 190, distance_local: 190}
      neighbors:
        - {address: 10.201.20.9, remote_as: 65009, route_map_in: RM, weight: 7, next_hop_self: true}
        - {address: 10.201.20.10, peer_profile: SPOKES}
        - {address: 10.201.20.11, remote_as: 65001, ipv4: {activate: true, route_reflector_client: true}}
`
	c := parse(t, yml)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("refused: %v", ps)
	}
	b := c.VirtualRouters[0].BGP
	old := &b.Neighbors[0]
	if v4 := old.Family(FamilyIPv4); !v4.Bool("activate") || v4.Str("route_map_in") != "RM" || v4.Str("next_hop_self") != "on" || len(old.Family(FamilyIPv6)) != 0 || old.OldRouteMapIn != "" || old.OldWeight != 0 {
		t.Errorf("the settings written before D211 were not moved: %v", v4)
	}
	if n, _ := old.Family(FamilyIPv4).Int("weight"); n != 7 {
		t.Errorf("weight %d", n)
	}
	if !c.BGPActive(&b.Neighbors[1], FamilyIPv4) || c.BGPActive(&b.Neighbors[1], FamilyIPv6) || b.Neighbors[2].ID() != "10.201.20.11" {
		t.Error("a neighbor is not active through its peer profile, or a neighbor has no name")
	}
	if b.Networks[1].Prefix != "10.201.30.0/24" || !b.Networks[1].Disabled || !b.Networks[1].Options.Bool("backdoor") || b.Networks[0].Disabled {
		t.Errorf("networks: %+v", b.Networks)
	}
	// Written out and read again, it is the same, in the new form only.
	text, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(text), "route_map_in: RM\n          weight") || !strings.Contains(string(text), "- 10.201.20.0/24") || !strings.Contains(string(text), "peer_profile: SPOKES") || !strings.Contains(string(text), "bgp_peer_profiles:") {
		t.Errorf("written:\n%s", text)
	}
	if again := parse(t, string(text)); len(again.Validate()) != 0 || !again.VirtualRouters[0].BGP.Neighbors[0].Family(FamilyIPv4).Bool("activate") {
		t.Errorf("read again: %v", again.Validate())
	}
	for change, want := range map[string]string{
		"options: {remote_as_type: external, bfd_profile: FAST}|options: {remote_as_type: internal, ttl_security_hops: 2}": "TTL security is only for a neighbor in a different AS",
		"bfd_profile: FAST}|bfd_profile: SLOW}":                                                                            "there is no BFD profile",
		"    bfd: true\n|    bfd: true\n    update_source: IN-0001\n":                                                      "set the update source interface on each neighbor",
		"{address: 10.201.20.11, remote_as: 65001,|{address: 10.201.20.11, remote_as: 65002,":                              "a route reflector client must be a neighbor in the AS of this gateway",
		"{address: 10.201.20.11, remote_as: 65001, ipv4|{interface: IN-0001, remote_as: 65001, ipv4":                       "field interface not found",
		"peer_profile: SPOKES}|peer_profile: OTHERS}":                                                                      "there is no BGP peer profile",
		"aggregates: [{prefix: 10.201.0.0/16, summary_only: true}]|aggregates: [{prefix: 10.201.0.0/16, route_map: NONE}]": "there is no route map",
	} {
		from, to, _ := strings.Cut(change, "|")
		if !strings.Contains(yml, from) {
			t.Fatalf("the fixture has no %q", from)
		}
		c, err := Parse([]byte(strings.Replace(yml, from, to, 1)))
		if err != nil {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v", to, err)
			}
			continue
		}
		found := false
		for _, p := range c.Validate() {
			found = found || strings.Contains(p.String(), want)
		}
		if !found {
			t.Errorf("%s:\n  wanted %q, got %v", to, want, c.Validate())
		}
	}
	// A setting that does not exist, or a value out of range, is refused
	// where the file is read.
	// Dynamic neighbors are not supported (D213): the key is not read.
	if _, err := Parse([]byte(strings.Replace(yml, "      neighbors:\n", "      listen_ranges: [{range: 10.201.20.128/25, peer_profile: SPOKES}]\n      neighbors:\n", 1))); err == nil {
		t.Error("listen_ranges was read")
	}
	for from, to := range map[string]string{
		"options: {bestpath_compare_routerid: true,": "options: {no_such_setting: 1, bestpath_compare_routerid: true,",
		"ipv4: {distance_external: 30,":              "ipv4: {distance_external: 300,",
	} {
		if !strings.Contains(yml, from) {
			t.Fatalf("the fixture has no %q", from)
		}
		if _, err := Parse([]byte(strings.Replace(yml, from, to, 1))); err == nil {
			t.Errorf("%s was read", to)
		}
	}
}

// The built-in BFD profiles (D218) are found by name, are valid as
// profiles, and their names cannot be taken.
func TestBuiltinBFDProfiles(t *testing.T) {
	const yml = `
interfaces:
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      neighbors:
        - {address: 10.201.20.9, remote_as: 65009, bfd: true, options: {bfd_profile: Palo-Alto}}
`
	c := parse(t, yml)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("a built-in BFD profile is not known: %v", ps)
	}
	if p := c.BFDProfile("Check-Point"); p == nil || !p.Builtin || p.Options["detect_multiplier"] != int64(10) {
		t.Errorf("Check-Point: %+v", p)
	}
	for _, p := range BuiltinBFDProfiles() {
		if !policyName.MatchString(p.Name) {
			t.Errorf("%s is not a name a profile may have", p.Name)
		}
		if _, bad := bgpopt.Clean(bgpopt.ScopeBFD, p.Options); len(bad) != 0 {
			t.Errorf("%s: %v", p.Name, bad)
		}
	}
	taken := parse(t, yml+"bfd_profiles:\n  - {name: Palo-Alto, options: {detect_multiplier: 5}}\n")
	if ps := taken.Validate(); len(ps) != 1 || !strings.Contains(ps[0].String(), "built-in BFD profile") {
		t.Errorf("a profile with the name of a built-in one: %v", ps)
	}
	if text, _ := c.Marshal(); strings.Contains(string(text), "bfd_profiles") {
		t.Errorf("built-in profiles are written to the file:\n%s", text)
	}
}

func TestBGPPasswordsAreNeverShown(t *testing.T) {
	c := parse(t, withBGP)
	b, _ := c.Redact().Marshal()
	if strings.Contains(string(b), "s3cret-md5") || !strings.Contains(string(b), Redacted) {
		t.Fatalf("the password is shown:\n%s", b)
	}
	if c.VirtualRouters[0].BGP.Neighbors[0].Password != "s3cret-md5" {
		t.Fatal("redacting changed the configuration itself")
	}
	// Saved back unchanged, the placeholder becomes the real password again.
	edited := parse(t, string(b))
	if missing := edited.RestoreSecrets(nil, c); len(missing) != 0 || edited.VirtualRouters[0].BGP.Neighbors[0].Password != "s3cret-md5" {
		t.Fatalf("%v %+v", missing, edited.VirtualRouters[0].BGP.Neighbors[0])
	}
	// A placeholder on a neighbor that has no password anywhere is asked for.
	edited = parse(t, strings.Replace(string(b), "remote_as: 65001", "remote_as: 65001\n          password: \""+Redacted+"\"", 1))
	if missing := edited.RestoreSecrets(c); len(missing) != 1 || !strings.Contains(missing[0], "BGP neighbor 10.99.0.1: type its password") {
		t.Fatalf("%v", missing)
	}
}

const withOSPF = `
interfaces:
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
virtual_routers:
  - name: VR-01
    bgp: {asn: 65001, redistribute: [ospf]}
    ospf:
      router_id: 10.255.0.1
      redistribute: [connected, bgp]
      interfaces:
        - {interface: TUN-0001, area: "0", address_families: [ipv4, ipv6], bfd: true, key: s3cret-ospf, key_id: 5}
        - {interface: TUN-0002, area: 0.0.0.10, address_families: [ipv6], cost: 50, hello: 5, dead: 20, key: sixteen-chars-ok, algorithm: md5}
        - {interface: IN-0001, area: "0", passive: true, network: broadcast}
        - {interface: LO-0001, area: "0"}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01}
loopbacks:
  - {id: 1, virtual_router: VR-01, addresses: [10.255.0.1/32]}
`

func TestOSPF(t *testing.T) {
	c := parse(t, withOSPF)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("a good OSPF configuration is refused: %v", ps)
	}
	if a, _ := c.VirtualRouters[0].OSPF.Interfaces[0].AreaID(); a != "0.0.0.0" {
		t.Errorf("area 0 is %s", a)
	}
	if a, ok := (OSPFInterface{Area: "258"}).AreaID(); a != "0.0.1.2" || !ok {
		t.Errorf("area 258 is %s", a)
	}
	for change, want := range map[string]string{
		"router_id: 10.255.0.1|router_id: x":                             "must have the format of an IPv4 address",
		"[connected, bgp]|[connected, rip]":                              "redistribute accepts connected, static, bgp and kernel",
		"area: \"0\", address_families|area: backbone, address_families": "must be a number or a dotted number",
		"area: 0.0.0.10|area: 0.0.0.300":                                 "must be a number or a dotted number",
		// OSPF for IPv4 needs an IPv4 address on the interface.
		"TUN-0002, area: 0.0.0.10, address_families: [ipv6]|TUN-0002, area: 0.0.0.10, address_families: [ipv4]": "the interface must have an IPv4 address",
		"interface: LO-0001|interface: LO-0007":         "is not an interface of this Virtual Router",
		"interface: LO-0001|interface: IN-0001":         "this name is defined two times",
		"hello: 5, dead: 20|hello: 15, dead: 20":        "at least two times the hello time",
		"key: sixteen-chars-ok|key: seventeen-chars-no": "with md5, the key can have up to 16 characters",
		"key: s3cret-ospf, key_id: 5|key_id: 5":         "but no key",
		"algorithm: md5|algorithm: sha1":                "must be hmac-sha-256 or md5",
		"network: broadcast|network: ring":              "must be point-to-point or broadcast",
		"cost: 50|cost: 70000":                          "the cost must be",
	} {
		from, to, _ := strings.Cut(change, "|")
		if !strings.Contains(withOSPF, from) {
			t.Fatalf("the test text lacks %q", from)
		}
		ps := parse(t, strings.Replace(withOSPF, from, to, 1)).Validate()
		found := false
		for _, p := range ps {
			found = found || strings.Contains(p.String(), want)
		}
		if !found {
			t.Errorf("%s\n  wanted %q, got %v", to, want, ps)
		}
	}
	// Each protocol can announce the other's routes only if the other is there.
	ps := parse(t, strings.Replace(withOSPF, "    bgp: {asn: 65001, redistribute: [ospf]}\n", "", 1)).Validate()
	if len(ps) != 1 || !strings.Contains(ps[0].String(), "redistribute bgp: this Virtual Router has no BGP") {
		t.Errorf("%v", ps)
	}
	// Keys are never shown, and come back when the placeholder does.
	b, _ := c.Redact().Marshal()
	if strings.Contains(string(b), "s3cret-ospf") || strings.Contains(string(b), "sixteen-chars-ok") {
		t.Fatalf("a key is shown:\n%s", b)
	}
	edited := parse(t, string(b))
	if missing := edited.RestoreSecrets(c); len(missing) != 0 || edited.VirtualRouters[0].OSPF.Interfaces[1].Key != "sixteen-chars-ok" {
		t.Fatalf("%v", missing)
	}
	if missing := parse(t, string(b)).RestoreSecrets(nil); len(missing) != 2 || !strings.Contains(missing[0], "OSPF on TUN-0001: type its key") {
		t.Fatalf("%v", missing)
	}
}

const withPolicy = `
schema_version: 1
prefix_lists:
  - name: BRANCH
    entries:
      - {prefix: 10.2.0.0/16, ge: 24, le: 28}
      - {action: deny, prefix: 10.3.3.0/24}
      - {prefix: "2001:db8::/32", le: 64}
route_maps:
  - name: FROM-PEER
    rules:
      - {match_prefix_list: BRANCH, set_local_preference: 200}
      - {action: deny}
  - name: TO-PEER
    rules:
      - {set_metric: 0, set_as_path_prepend: [65001, 65001]}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      redistribute: [connected, static]
      redistribute_route_maps: {static: TO-PEER}
      neighbors:
        - {address: 169.254.1.2, remote_as: 64512, route_map_in: FROM-PEER, route_map_out: TO-PEER}
    ospf:
      redistribute: [bgp]
      redistribute_route_maps: {bgp: FROM-PEER}
      interfaces: [{interface: TUN-0001, area: "0"}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`

func TestPrefixListsAndRouteMaps(t *testing.T) {
	c := parse(t, withPolicy)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("a good routing policy is refused: %v", ps)
	}
	if m := c.RouteMap("TO-PEER"); m == nil || m.Rules[0].Metric == nil || *m.Rules[0].Metric != 0 {
		t.Error("a metric of 0 is a metric that is set")
	}
	// It survives being written out and read again.
	text, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if again := parse(t, string(text)); len(again.PrefixLists) != 1 || len(again.RouteMaps) != 2 || again.VirtualRouters[0].BGP.RedistributeMaps["static"] != "TO-PEER" {
		t.Errorf("lost in writing:\n%s", text)
	}
	for change, want := range map[string]string{
		"name: BRANCH|name: 9BRANCH":                              "must start with a letter",
		"prefix: 10.2.0.0/16, ge: 24|prefix: 10.2.0.0/16, ge: 16": "the shortest length must be from 17 to 32",
		"ge: 24, le: 28|ge: 28, le: 24":                           "cannot be more than the longest length",
		"prefix: 10.3.3.0/24|prefix: 10.3.3.1/24":                 "Did you mean 10.3.3.0/24?",
		"le: 64|le: 129":                                          "the longest length must be from 33 to 128",
		"action: deny, prefix|action: drop, prefix":               "the action must be permit or deny",
		"match_prefix_list: BRANCH|match_prefix_list: OTHER":      "there is no prefix list \"OTHER\"",
		"- {action: deny}|- {action: deny, set_metric: 5}":        "a Deny rule cannot have settings on the Set tab",
		"[65001, 65001]|[0]":                                      "must be 1 to 4294967295",
		"route_map_in: FROM-PEER|route_map_in: NONE":              "there is no route map \"NONE\"",
		"{static: TO-PEER}|{static: GONE}":                        "there is no route map \"GONE\" (named for static routes)",
		"{static: TO-PEER}|{ospf: TO-PEER}":                       "set for ospf routes, but these routes are not announced",
		"{bgp: FROM-PEER}|{connected: FROM-PEER}":                 "set for connected routes, but these routes are not announced",
		"  - name: TO-PEER\n    rules:\n      - {set_metric: 0, set_as_path_prepend: [65001, 65001]}\n|  - name: TO-PEER\n    rules: []\n": "thus it refuses every route",
	} {
		from, to, _ := strings.Cut(change, "|")
		if !strings.Contains(withPolicy, from) {
			t.Fatalf("the test text lacks %q", from)
		}
		ps := parse(t, strings.Replace(withPolicy, from, to, 1)).Validate()
		found := false
		for _, p := range ps {
			found = found || strings.Contains(p.String(), want)
		}
		if !found {
			t.Errorf("%s\n  wanted %q, got %v", to, want, ps)
		}
	}
}

func TestOwnCryptoProfiles(t *testing.T) {
	const text = `
schema_version: 1
ike_profiles:
  - {name: p1-own, version: 2, encryption: [aes256], integrity: [sha256], dh: [ecp256], lifetime: 8h, dpd: {enabled: true, interval: 10s, action: restart}}
ipsec_profiles:
  - {name: p2-own, protocol: esp, encryption: [aes256gcm16], lifetime: 1h, anti_replay: {enabled: true, window: 128}}
`
	if ps := parse(t, text).Validate(); len(ps) != 0 {
		t.Fatalf("good profiles are refused: %v", ps)
	}
	for change, want := range map[string]string{
		"name: p1-own|name: p1-NIST-SP800-77r1":                                         "the name of a built-in profile",
		"name: p1-own|name: \"two words\"":                                              "the name must start with",
		"encryption: [aes256], integrity: [sha256]|encryption: [aes256], integrity: []": "select an authentication hash for the CBC ciphers",
		"dh: [ecp256]|dh: [modp1024]":                                                   "is not available",
		"lifetime: 8h, dpd|lifetime: 0s, dpd":                                           "a lifetime is necessary",
		"window: 128|window: 5000":                                                      "the window must be 32 to 4096",
		"encryption: [aes256gcm16]|encryption: []":                                      "select at least one encryption algorithm",
		"name: p2-own, protocol: esp|name: p2-own, protocol: ah":                        "only ESP is supported",
	} {
		from, to, _ := strings.Cut(change, "|")
		if !strings.Contains(text, from) {
			t.Fatalf("the test text lacks %q", from)
		}
		ps := parse(t, strings.Replace(text, from, to, 1)).Validate()
		found := false
		for _, p := range ps {
			found = found || strings.Contains(p.String(), want)
		}
		if !found {
			t.Errorf("%s\n  wanted %q, got %v", to, want, ps)
		}
	}
	// A warning of the profile check (anti-replay off) does not refuse a commit.
	if ps := parse(t, strings.Replace(text, "anti_replay: {enabled: true, window: 128}", "anti_replay: {enabled: false}", 1)).Validate(); len(ps) != 0 {
		t.Errorf("a warning became a problem: %v", ps)
	}
}

const withObjects = `
schema_version: 1
interfaces:
  - {label: OUT-0001, addresses: [192.0.2.1/24]}
virtual_routers: [{name: VR-01}]
tunnel_interfaces: [{id: 1, virtual_router: VR-01}]
tags:
  - {name: prod, color: red}
  - {name: branch, color: blue, comment: branch offices}
addresses:
  - {name: site-b-gw, value: 192.0.2.3, tags: [prod]}
  - {name: site-b-name, value: gw.example.net}
  - {name: our-lan, value: 10.1.0.0/16, tags: [prod, branch]}
  - {name: their-v6, value: "2001:db8:9::/48"}
vpn_connections:
  - name: site-b
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: site-b-gw
    auth: {local: {method: psk}, peer: {method: psk}, psk: first-secret-key}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0001
    proxy_id_local: [our-lan]
    proxy_id_remote: [10.9.0.0/16]
    tags: [prod]
`

func TestAddressObjectsAndTags(t *testing.T) {
	c := parse(t, withObjects)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("good objects are refused: %v", ps)
	}
	v := c.Resolved(&c.VPNConnections[0])
	if v.PeerAddresses.First() != "192.0.2.3" || v.ProxyIDLocal[0] != "10.1.0.0/16" || c.VPNConnections[0].PeerAddresses.First() != "site-b-gw" {
		t.Errorf("resolved: %+v", v)
	}
	if k := []string{c.Addresses[0].Kind(), c.Addresses[1].Kind(), c.Addresses[2].Kind()}; k[0] != AddressHost || k[1] != AddressName || k[2] != AddressNetwork {
		t.Errorf("kinds: %v", k)
	}
	// A host in a Proxy ID is a network of one address.
	if p := c.Proxies([]string{"site-b-gw", "10.0.0.0/8"}); p[0] != "192.0.2.3/32" || p[1] != "10.0.0.0/8" {
		t.Errorf("%v", p)
	}
	for change, want := range map[string]string{
		"name: site-b-gw, value: 192.0.2.3|name: 9gw, value: 192.0.2.3": "the name must start with a letter",
		"value: 10.1.0.0/16|value: 10.1.0.5/16":                         "Did you mean 10.1.0.0/16, or the single address 10.1.0.5?",
		"value: gw.example.net|value: \"not a name\"":                   "is not an address (192.0.2.5), a network",
		"name: site-b-name|name: site-b-gw":                             "there are two addresses with this name",
		"tags: [prod, branch]|tags: [prod, gone]":                       "there is no tag \"gone\"",
		"color: red|color: pink":                                        "the color must be one of red",
		"    tags: [prod]|    tags: [nope]":                             "VPN Connection site-b: there is no tag \"nope\"",
		"peer_address: site-b-gw|peer_address: our-lan":                 "the address object our-lan is a network (10.1.0.0/16). A peer address must be one address or a host name",
		"peer_address: site-b-gw|peer_address: no_such_object":          "is not an IP address, a host name or an address object",
		"proxy_id_local: [our-lan]|proxy_id_local: [site-b-name]":       "the address object site-b-name is a host name (gw.example.net)",
		"proxy_id_local: [our-lan]|proxy_id_local: [their-v6]":          "does not match the proxy ID address family ipv4",
		"proxy_id_local: [our-lan]|proxy_id_local: [missing]":           "is not a network (such as 10.0.0.0/8) or an address object",
	} {
		from, to, _ := strings.Cut(change, "|")
		if !strings.Contains(withObjects, from) {
			t.Fatalf("the test text lacks %q", from)
		}
		ps := parse(t, strings.Replace(withObjects, from, to, 1)).Validate()
		found := false
		for _, p := range ps {
			found = found || strings.Contains(p.String(), want)
		}
		if !found {
			t.Errorf("%s\n  wanted %q, got %v", to, want, ps)
		}
	}
	// A peer by an object that holds a host name is good.
	if ps := parse(t, strings.Replace(withObjects, "peer_address: site-b-gw", "peer_address: site-b-name", 1)).Validate(); len(ps) != 0 {
		t.Errorf("a host name object as peer: %v", ps)
	}
}

const withAreas = `
schema_version: 1
interfaces:
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.1.0.1/24, "fd00:1::1/64"]}
virtual_routers:
  - name: VR-01
    ospf:
      interfaces:
        - {interface: IN-0001, area: "0", address_families: [ipv4, ipv6]}
        - {interface: TUN-0001, area: "1", address_families: [ipv4, ipv6]}
      areas:
        - {area: "1", type: stub, no_summary: true}
        - {area: 0.0.0.0, ranges: [10.1.0.0/16, "fd00:1::/32"]}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`

func TestOSPFAreas(t *testing.T) {
	if ps := parse(t, withAreas).Validate(); len(ps) != 0 {
		t.Fatalf("good areas are refused: %v", ps)
	}
	for change, want := range map[string]string{
		`{area: "1", type: stub, no_summary: true}|{area: "0", type: stub}`:       "area 0 is the backbone. It cannot have the Type Stub or NSSA",
		`{area: "1", type: stub, no_summary: true}|{area: "1", type: transit}`:    "the Type must be Normal, Stub or NSSA",
		`{area: "1", type: stub, no_summary: true}|{area: "1", no_summary: true}`: "Totally stubby and Totally NSSA (no_summary) are only for an area of the Type Stub or NSSA",
		`{area: "1", type: stub, no_summary: true}|{area: "1"}`:                   "nothing is set for this area",
		`{area: "1", type: stub, no_summary: true}|{area: "7", type: nssa}`:       "no interface of this Virtual Router is in this area",
		`{area: "1", type: stub, no_summary: true}|{area: one, type: stub}`:       "the area must be a number or a dotted number",
		`{area: "1", type: stub, no_summary: true}|{area: 0.0.0.0, type: ""}`:     "the area is set up two times",
		`ranges: [10.1.0.0/16, "fd00:1::/32"]|ranges: [10.1.0.5/16]`:              "Did you mean 10.1.0.0/16?",
		`ranges: [10.1.0.0/16, "fd00:1::/32"]|ranges: [10.1.0.0/16, 10.1.0.0/16]`: "is in the list two times",
		`ranges: [10.1.0.0/16, "fd00:1::/32"]|ranges: [ten]`:                      "is not a network",
	} {
		from, to, _ := strings.Cut(change, "|")
		if !strings.Contains(withAreas, from) {
			t.Fatalf("the test text lacks %q", from)
		}
		ps := parse(t, strings.Replace(withAreas, from, to, 1)).Validate()
		found := false
		for _, p := range ps {
			found = found || strings.Contains(p.String(), want)
		}
		if !found {
			t.Errorf("%s\n  wanted %q, got %v", to, want, ps)
		}
	}
}

func TestRouteMapRulesAboutCommunitiesAndASPaths(t *testing.T) {
	const text = `
schema_version: 1
route_maps:
  - name: BY-MARK
    rules:
      - {match_community: "65001:100", match_origin_as: 64512, set_communities: ["65001:200", no-export]}
      - {action: deny, match_through_as: 65009}
      - {set_communities: ["65001:1"], replace_communities: true}
  - name: PLAIN
    rules: [{}]
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      redistribute: [static]
      redistribute_route_maps: {static: BY-MARK}
      neighbors: [{address: 169.254.1.2, remote_as: 64512, route_map_in: BY-MARK}]
    ospf:
      redistribute: [static]
      redistribute_route_maps: {static: PLAIN}
      interfaces: [{interface: TUN-0001, area: "0"}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`
	c := parse(t, text)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("good rules are refused: %v", ps)
	}
	if !c.RouteMap("BY-MARK").BGPOnly() || c.RouteMap("PLAIN").BGPOnly() {
		t.Error("which route map is for BGP only")
	}
	for _, good := range []string{"0:0", "65535:65535", "no-export", "no-advertise", "local-AS"} {
		if !ValidCommunity(good) {
			t.Errorf("%s is a community", good)
		}
	}
	for _, bad := range []string{"", "65001", "65536:1", "1:65536", "a:b", "01:1", "1:2:3", "internet;x", "65001:100 additive"} {
		if ValidCommunity(bad) {
			t.Errorf("%q is no community", bad)
		}
	}
	for change, want := range map[string]string{
		`match_community: "65001:100"|match_community: "65001"`:                                 "is not a community",
		`set_communities: ["65001:200", no-export]|set_communities: [export]`:                   "is not a community",
		`{set_communities: ["65001:1"], replace_communities: true}|{replace_communities: true}`: "it gives no community to put in their place",
		`{action: deny, match_through_as: 65009}|{action: deny, set_communities: ["1:1"]}`:      "a Deny rule cannot have settings on the Set tab",
		// OSPF would drop the match and accept every route: refused at commit
		`{static: PLAIN}|{static: BY-MARK}`: "Only BGP knows these properties of a route. OSPF cannot announce routes through this route map",
	} {
		from, to, _ := strings.Cut(change, "|")
		if !strings.Contains(text, from) {
			t.Fatalf("the test text lacks %q", from)
		}
		ps := parse(t, strings.Replace(text, from, to, 1)).Validate()
		found := false
		for _, p := range ps {
			found = found || strings.Contains(p.String(), want)
		}
		if !found {
			t.Errorf("%s\n  wanted %q, got %v", to, want, ps)
		}
	}
}

// A configuration of before D202 is read as one with the labels of now,
// wherever a label stands, and nowhere else.
func TestOldLabelsAreRead(t *testing.T) {
	old := strings.NewReplacer("OUT-0001", "OUT-01", "IN-0001", "IN-01", "TUN-0001", "TUN-01", "TUN-0002", "TUN-02").Replace(good)
	if old == good || !OldLabels([]byte(old)) || OldLabels([]byte(good)) {
		t.Fatal("the test is stale, or the labels of before are not seen")
	}
	c := parse(t, old)
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("problems:\n%s", text(ps))
	}
	out, _ := c.Marshal()
	if strings.Contains(string(out), "OUT-01\n") || !strings.Contains(string(out), "label: OUT-0001") || !strings.Contains(string(out), "tunnel_interface: TUN-0001") {
		t.Fatalf("%s", out)
	}
	// A pre-shared key that looks like a label is left as it is.
	if c := parse(t, strings.Replace(old, "psk: correct-horse-battery", "psk: TUN-01", 1)); c.VPNConnections[0].Auth.PSK != "TUN-01" {
		t.Fatalf("a key was rewritten: %q", c.VPNConnections[0].Auth.PSK)
	}
}
