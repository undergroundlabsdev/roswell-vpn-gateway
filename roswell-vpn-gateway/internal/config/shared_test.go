// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

const (
	gw1 = "cf61d42d-5d44-4c47-9bd8-63845817669d"
	gw2 = "6a3f3c69-7b58-4281-91e5-21804272c91e"
)

// flat writes one gateway's view by itself, as a file of before the sections.
func flat(t *testing.T, c *Config) string {
	t.Helper()
	alone := *c
	alone.origin = nil
	b, err := alone.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAFileOfBeforeBecomesThisGatewaysOwn(t *testing.T) {
	old, err := ParseFor([]byte(good), gw1, "roswell-gw1")
	if err != nil {
		t.Fatal(err)
	}
	before := flat(t, old)
	b, err := old.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, want := range []string{"schema_version: 2", "gateways:\n  - uuid: " + gw1 + "\n    name: roswell-gw1\n", "        addresses:\n          - 192.0.2.1/24",
		"local_address: 192.0.2.1"} {
		if !strings.Contains(text, want) {
			t.Errorf("the new file lacks %q:\n%s", want, text)
		}
	}
	// The common part holds no address, route or local end.
	common := text[:strings.Index(text, "gateways:")]
	for _, not := range []string{"192.0.2.1", "10.201.20.1/24", "static_routes", "local_address", "outside_interface", "169.254.1.1"} {
		if strings.Contains(common, not) {
			t.Errorf("the common part holds %q:\n%s", not, common)
		}
	}
	for _, want := range []string{"label: OUT-0001", "virtual_router: VR-01", "peer_address: 192.0.2.3", "psk: correct-horse-battery", "tunnel_interface: TUN-0001"} {
		if !strings.Contains(common, want) {
			t.Errorf("the common part lacks %q:\n%s", want, common)
		}
	}
	// Read again, by Parse since there is one gateway, it is what it was,
	// and it is still valid.
	again, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if after := flat(t, again); after != before {
		t.Errorf("the view changed in the conversion:\n--- before\n%s--- after\n%s", before, after)
	}
	if ps := again.ValidateAll(); len(ps) != 0 {
		t.Errorf("%v", ps)
	}
	if again.Gateway() != gw1 || !again.HasSection() || len(again.OtherGateways()) != 0 {
		t.Errorf("whose view: %s", again.Gateway())
	}
	// Written a second time it is the same text: the conversion is settled.
	if b2, _ := again.Marshal(); string(b2) != text {
		t.Errorf("a second writing differs:\n%s", b2)
	}
	// Without a UUID a file of before stays as it is.
	plain, _ := ParseFor([]byte(good), "", "")
	if pb, _ := plain.Marshal(); strings.Contains(string(pb), "schema_version: 2") || strings.Contains(string(pb), "uuid:") {
		t.Error("a file of before got sections although no gateway was named")
	}
}

const twoGateways = `
schema_version: 2
interfaces:
  - {label: OUT-0001}
  - {label: IN-0001, virtual_router: VR-01}
virtual_routers:
  - {name: VR-01}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01}
  - {id: 2, virtual_router: VR-01}
vpn_connections:
  - name: site-b
    peer_address: 192.0.2.3
    auth: {local: {method: psk}, peer: {method: psk}, psk: correct-horse-battery}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0001
    nat:
      - {name: same-size, type: static, real: 10.201.20.0/24, seen_as: 10.250.20.0/24}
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
        static_routes: [{destination: 10.203.10.0/24, next_hop: interface, interface: TUN-0001}]
        bgp: {asn: 65001, neighbors: [{address: 169.254.1.2, remote_as: 65003, password: gw1-secret}]}
    vpn_connections:
      - name: site-b
        outside_interface: OUT-0001
        local_address: 192.0.2.1
        nat:
          - {name: hide, type: port, real: 10.50.0.0/16, seen_as: 169.254.1.1}
  - uuid: 6a3f3c69-7b58-4281-91e5-21804272c91e
    name: roswell-gw2
    interfaces:
      - {label: OUT-0001, addresses: [192.0.2.2/24]}
      - {label: IN-0001, addresses: [10.201.20.2/24]}
    tunnel_interfaces:
      - {id: 1, addresses: [169.254.2.1/30]}
    virtual_routers:
      - name: VR-01
        bgp: {asn: 65001, neighbors: [{address: 169.254.2.2, remote_as: 65003, password: gw2-secret}]}
    vpn_connections:
      - {name: site-b, outside_interface: OUT-0001, local_address: 192.0.2.2}
`

func TestEachGatewaySeesTheCommonPartWithItsOwnValues(t *testing.T) {
	if _, err := Parse([]byte(twoGateways)); err == nil || !strings.Contains(err.Error(), "has 2 gateways") {
		t.Fatalf("a file of two gateways read without saying whose view: %v", err)
	}
	a, err := ParseFor([]byte(twoGateways), gw1, "roswell-gw1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ParseFor([]byte(twoGateways), gw2, "roswell-gw2")
	if ps := a.ValidateAll(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	if a.Interfaces[0].Addresses[0] != "192.0.2.1/24" || b.Interfaces[0].Addresses[0] != "192.0.2.2/24" || a.VPNConnections[0].LocalAddress != "192.0.2.1" || b.VPNConnections[0].LocalAddress != "192.0.2.2" {
		t.Error("each gateway does not see its own addresses")
	}
	if len(a.VirtualRouters[0].StaticRoutes) != 1 || len(b.VirtualRouters[0].StaticRoutes) != 0 || b.VirtualRouters[0].BGP.Neighbors[0].Address != "169.254.2.2" {
		t.Error("routes and BGP are not each gateway's own")
	}
	// The same-size NAT rule is common; the one that hides behind an
	// address of gateway 1 is gateway 1's alone.
	if len(a.VPNConnections[0].NAT) != 2 || len(b.VPNConnections[0].NAT) != 1 || b.VPNConnections[0].NAT[0].Name != "same-size" {
		t.Errorf("NAT: %+v / %+v", a.VPNConnections[0].NAT, b.VPNConnections[0].NAT)
	}
	if others := a.OtherGateways(); len(others) != 1 || others[0].Name != "roswell-gw2" {
		t.Errorf("%+v", others)
	}

	// A change made in gateway 1's view: an address of its own, a tag in
	// the common part, and a second Tunnel Interface removed.
	a.Interfaces[1].Addresses = []string{"10.201.20.1/24", "10.201.21.1/24"}
	a.Tags = []Tag{{Name: "prod", Color: "red"}}
	a.TunnelInterfaces = a.TunnelInterfaces[:1]
	out, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := ParseFor(out, gw1, "roswell-gw1")
	b2, _ := ParseFor(out, gw2, "roswell-gw2")
	if len(a2.Interfaces[1].Addresses) != 2 || len(b2.Interfaces[1].Addresses) != 1 || b2.Interfaces[1].Addresses[0] != "10.201.20.2/24" {
		t.Error("gateway 1's own change reached gateway 2, or was lost")
	}
	if len(b2.Tags) != 1 || len(b2.TunnelInterfaces) != 1 || b2.VirtualRouters[0].BGP.Neighbors[0].Password != "gw2-secret" {
		t.Error("a common change did not reach gateway 2, or gateway 2's own values were lost")
	}
	// A VPN Connection deleted in one view is gone for both, with what
	// each gateway held for it.
	a2.VPNConnections = nil
	out, _ = a2.Marshal()
	if strings.Contains(string(out), "site-b") || strings.Contains(string(out), "local_address") {
		t.Errorf("a deleted VPN Connection left something behind:\n%s", out)
	}
}

func TestAGatewayWithoutItsEndOfAVPNConnection(t *testing.T) {
	text := strings.Replace(twoGateways, "      - {name: site-b, outside_interface: OUT-0001, local_address: 192.0.2.2}\n", "", 1)
	text = strings.Replace(text, "        bgp: {asn: 65001, neighbors: [{address: 169.254.2.2, remote_as: 65003, password: gw2-secret}]}\n", "", 1)
	b, err := ParseFor([]byte(text), gw2, "roswell-gw2")
	if err != nil {
		t.Fatal(err)
	}
	// It is no fault: the VPN Connection is there, not applied on this gateway.
	if ps := b.ValidateAll(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	if v := &b.VPNConnections[0]; !v.Unplaced() || v.IsEnabled() {
		t.Error("a VPN Connection without a local end counts as in use here")
	}
	a, _ := ParseFor([]byte(text), gw1, "roswell-gw1")
	if v := &a.VPNConnections[0]; v.Unplaced() || !v.IsEnabled() {
		t.Error("gateway 1's end was lost")
	}
	// Saving gateway 2's view keeps the VPN Connection and gateway 1's end.
	out, _ := b.Marshal()
	if a2, _ := ParseFor(out, gw1, "roswell-gw1"); len(a2.VPNConnections) != 1 || a2.VPNConnections[0].LocalAddress != "192.0.2.1" {
		t.Errorf("saved from gateway 2:\n%s", out)
	}
	// Which certificate is a gateway's own is asked only of a gateway
	// that has an end of the VPN Connection: the second member of a
	// cluster takes the first member's configuration as it is.
	certs := strings.Replace(text, "        local_address: 192.0.2.1\n", "        local_address: 192.0.2.1\n        local_cert: gw1-cert\n", 1)
	certs = strings.Replace(certs, "auth: {local: {method: psk}, peer: {method: psk}, psk: correct-horse-battery}", "auth: {local: {method: certificate}, peer: {method: certificate, ca: lab-ca}}", 1)
	if !strings.Contains(certs, "gw1-cert") || !strings.Contains(certs, "lab-ca") {
		t.Fatal("the test's configuration changed")
	}
	if bc, err := ParseFor([]byte(certs), gw2, "roswell-gw2"); err != nil || len(bc.Validate()) != 0 || !bc.VPNConnections[0].Unplaced() {
		t.Errorf("certificates, seen from the gateway without an end: %v %v", err, bc.Validate())
	}
	if ac, _ := ParseFor([]byte(certs), gw1, "roswell-gw1"); len(ac.Validate()) != 0 || ac.VPNConnections[0].Auth.Local.Cert != "gw1-cert" {
		t.Errorf("certificates, seen from the gateway with the end: %v", ac.Validate())
	}
	// Who uses a certificate is asked of every gateway in the file (D262):
	// the PKI is the same on all members.
	ac, _ := ParseFor([]byte(certs), gw1, "roswell-gw1")
	bc, _ := ParseFor([]byte(certs), gw2, "roswell-gw2")
	name := ac.VPNConnections[0].Name
	if got := ac.CertificateUsers("gw1-cert", false); len(got) != 1 || got[0] != name {
		t.Errorf("the certificate's users, from its gateway: %v", got)
	}
	if got := bc.CertificateUsers("gw1-cert", false); len(got) != 1 || got[0] != name+" (on roswell-gw1)" {
		t.Errorf("the certificate's users, from the other gateway: %v", got)
	}
	if got := bc.CertificateUsers("lab-ca", true); len(got) != 1 || got[0] != name {
		t.Errorf("the trusted CA's users: %v", got)
	}
	if ac.CertificateUsers("lab-ca", false) != nil || ac.CertificateUsers("gw1-cert", true) != nil || ac.CertificateUsers("other", false) != nil {
		t.Error("a certificate nobody names has users")
	}
	// A gateway that is not in the file at all sees the common part only.
	c, _ := ParseFor([]byte(text), "00000000-0000-4000-8000-000000000003", "third")
	if c.HasSection() || len(c.Interfaces) != 2 || len(c.Interfaces[0].Addresses) != 0 || len(c.OtherGateways()) != 2 {
		t.Errorf("a gateway without a section: %+v", c.Interfaces)
	}
}

func TestSecretsOfEveryGatewayAreHiddenAndPutBack(t *testing.T) {
	a, _ := ParseFor([]byte(twoGateways), gw1, "roswell-gw1")
	shown, err := a.Redact().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"gw1-secret", "gw2-secret", "correct-horse-battery"} {
		if strings.Contains(string(shown), secret) {
			t.Errorf("%s is shown:\n%s", secret, shown)
		}
	}
	if strings.Count(string(shown), Redacted) != 3 {
		t.Errorf("placeholders:\n%s", shown)
	}
	// Hiding did not touch the configuration itself.
	if real, _ := a.Marshal(); !strings.Contains(string(real), "gw2-secret") {
		t.Error("hiding the secrets changed the configuration")
	}
	// What comes back from an admin with the placeholders gets the real
	// values again, for both gateways.
	edited, _ := ParseFor(shown, gw1, "roswell-gw1")
	if missing := edited.RestoreSecrets(a); len(missing) != 0 {
		t.Fatalf("%v", missing)
	}
	back, _ := edited.Marshal()
	for _, secret := range []string{"gw1-secret", "gw2-secret", "correct-horse-battery"} {
		if !strings.Contains(string(back), secret) {
			t.Errorf("%s was not put back:\n%s", secret, back)
		}
	}
	// A placeholder for which nothing is known is named, with its gateway.
	orphan, _ := ParseFor([]byte(strings.Replace(string(shown), "address: 169.254.2.2", "address: 169.254.2.6", 1)), gw1, "roswell-gw1")
	if missing := orphan.RestoreSecrets(a); len(missing) != 1 || !strings.Contains(missing[0], "Gateway roswell-gw2: ") || !strings.Contains(missing[0], "169.254.2.6") {
		t.Errorf("%v", missing)
	}
}

func TestProblemsOfTheWholeFile(t *testing.T) {
	for change, want := range map[string]string{
		// a fault in the other gateway's part is told with its name
		"      - {name: site-b, outside_interface: OUT-0001, local_address: 192.0.2.2}|      - {name: site-b, outside_interface: OUT-0001, local_address: 192.0.2.77}": "Gateway roswell-gw2, VPN Connection site-b: local address 192.0.2.77 is not an address of OUT-0001",
		// values in the wrong part of the file
		"  - {label: OUT-0001}\n|  - {label: OUT-0001, addresses: [192.0.2.9/24]}\n":                                                                                         "Interface OUT-0001: its addresses, gateways and MTU must be in the section of a gateway",
		"  - {name: VR-01}\n|  - {name: VR-01, static_routes: [{destination: 10.9.0.0/16, next_hop: discard}]}\n":                                                            "Virtual Router VR-01: its static routes, BGP and OSPF must be in the section of a gateway",
		"      - {name: same-size, type: static, real: 10.201.20.0/24, seen_as: 10.250.20.0/24}|      - {name: hid, type: port, real: 10.201.20.0/24, seen_as: 169.254.1.1}": "a rule that hides a network behind one address names an address of one gateway",
		"      - {id: 1, addresses: [169.254.2.1/30]}|      - {id: 7, addresses: [169.254.2.1/30]}":                                                                          "Gateway roswell-gw2: its section has Tunnel Interface TUN-0007, which the configuration does not have",
		// the two ends of one VPN Connection must not name themselves alike
		"      - {name: site-b, outside_interface: OUT-0001, local_address: 192.0.2.2}|      - {name: site-b, outside_interface: OUT-0001, local_address: 192.0.2.2, local_id: {type: ipv4, value: 192.0.2.1}}": "gateways roswell-gw1 and roswell-gw2 both give the local ID 192.0.2.1",
	} {
		from, to, _ := strings.Cut(change, "|")
		if !strings.Contains(twoGateways, from) {
			t.Fatalf("the test text lacks %q", from)
		}
		c, err := ParseFor([]byte(strings.Replace(twoGateways, from, to, 1)), gw1, "roswell-gw1")
		if err != nil {
			t.Fatalf("%s: %v", to, err)
		}
		found := false
		for _, p := range c.ValidateAll() {
			found = found || strings.Contains(p.String(), want)
		}
		if !found {
			t.Errorf("%s\n  wanted %q, got %v", to, want, c.ValidateAll())
		}
	}
	// A section without a UUID, or two for one gateway, cannot be read at all.
	if _, err := ParseFor([]byte(strings.Replace(twoGateways, "  - uuid: 6a3f3c69-7b58-4281-91e5-21804272c91e", "  - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d", 1)), gw1, ""); err == nil {
		t.Error("two sections for one gateway were read")
	}
}

// A fault in what both members share is said once, as this member sees it;
// one that only the other member has, or has in other words, keeps the
// other member's name (D339).
func TestASharedProblemIsSaidOnce(t *testing.T) {
	text := strings.Replace(twoGateways, "vpn_connections:\n  - name: site-b",
		"ike_profiles:\n  - {name: p1-v1, version: 1, encryption: [aes256], integrity: [sha256], dh: [ecp256], lifetime: 8h}\nvpn_connections:\n  - name: site-b", 1)
	text = strings.Replace(text, "ike_profile: p1-Roswell-Default", "ike_profile: p1-v1", 1)
	// The other member's own fault, to be kept with its name.
	text = strings.Replace(text, "{name: site-b, outside_interface: OUT-0001, local_address: 192.0.2.2}", "{name: site-b, outside_interface: OUT-0001, local_address: 192.0.2.77}", 1)
	c, err := ParseFor([]byte(text), gw1, "roswell-gw1")
	if err != nil {
		t.Fatal(err)
	}
	ps := c.ValidateAll()
	plain, named, other := 0, 0, 0
	for _, p := range ps {
		switch {
		case strings.HasPrefix(p.Where, "IKE Crypto Profile p1-v1"):
			plain++
		case strings.HasPrefix(p.Where, "Gateway roswell-gw2, IKE Crypto Profile p1-v1"):
			named++
		case p.String() == "Gateway roswell-gw2, VPN Connection site-b: local address 192.0.2.77 is not an address of OUT-0001":
			other++
		}
	}
	if plain == 0 || named != 0 || other != 1 {
		t.Errorf("the profile's problems %d times plain and %d times with the other member's name, the other member's own %d times:\n%v", plain, named, other, ps)
	}
}

func TestEachGatewayKeepsItsOwnManagementSettings(t *testing.T) {
	const file = `
schema_version: 2
virtual_routers: [{name: VR-01}]
gateways:
  - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d
    name: gw1
    management:
      hostname: gw1
      addresses: [172.30.10.111/24]
      gateways: [172.30.10.1]
      static_routes: [{destination: 10.99.0.0/16, gateway: 172.30.10.9}]
      dns_servers: [172.31.10.31]
      dns_search: [lab.example]
  - uuid: 6a3f3c69-7b58-4281-91e5-21804272c91e
    name: gw2
    management: {hostname: gw2, dns_servers: [172.31.10.41]}
`
	one, err := ParseFor([]byte(file), "cf61d42d-5d44-4c47-9bd8-63845817669d", "gw1")
	if err != nil {
		t.Fatal(err)
	}
	if one.System == nil || one.System.Hostname != "gw1" || one.System.Addresses[0] != "172.30.10.111/24" || len(one.System.StaticRoutes) != 1 {
		t.Fatalf("gw1's view: %+v", one.System)
	}
	if ps := one.Validate(); len(ps) != 0 {
		t.Fatalf("good settings are refused: %v", ps)
	}
	two, _ := ParseFor([]byte(file), "6a3f3c69-7b58-4281-91e5-21804272c91e", "gw2")
	if two.System == nil || two.System.Hostname != "gw2" || len(two.System.Addresses) != 0 {
		t.Fatalf("gw2's view: %+v", two.System)
	}
	// gw1 changes its own; gw2's are as they were, in the file.
	one.System.DNSServers = []string{"172.31.10.41", "172.31.10.31"}
	out, err := one.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	two, _ = ParseFor(out, "6a3f3c69-7b58-4281-91e5-21804272c91e", "gw2")
	again, _ := ParseFor(out, "cf61d42d-5d44-4c47-9bd8-63845817669d", "gw1")
	if two.System == nil || two.System.Hostname != "gw2" || len(again.System.DNSServers) != 2 {
		t.Fatalf("after gw1's change:\n%s", out)
	}
	// Settings that are taken away leave nothing behind, and the gateway is
	// then left as its operating system has it.
	again.System = nil
	out, _ = again.Marshal()
	if strings.Contains(string(out), "172.30.10.111") || !strings.Contains(string(out), "hostname: gw2") {
		t.Fatalf("after removing gw1's:\n%s", out)
	}
	// What is refused.
	for change, want := range map[string]string{
		"hostname: gw1|hostname: GW_1":                                 "host name",
		"addresses: [172.30.10.111/24]|addresses: [172.30.10.0/24]":    "network or broadcast",
		"addresses: [172.30.10.111/24]|addresses: [172.30.10.111]":     "prefix length",
		"gateways: [172.30.10.1]|gateways: [10.31.0.1]":                "not in a subnet",
		"gateways: [172.30.10.1]|gateways: [172.30.10.1, 172.30.10.2]": "more than one default route",
		"destination: 10.99.0.0/16|destination: 0.0.0.0/0":             "set a default route as the default route",
		"destination: 10.99.0.0/16|destination: 10.99.0.1/16":          "host bits",
		"gateway: 172.30.10.9|gateway: fd00::9":                        "other address family",
		"dns_servers: [172.31.10.31]|dns_servers: [dns.example]":       "name server",
		"dns_search: [lab.example]|dns_search: [\"not a domain\"]":     "search domain",
	} {
		parts := strings.SplitN(change, "|", 2)
		c, err := ParseFor([]byte(strings.Replace(file, parts[0], parts[1], 1)), "cf61d42d-5d44-4c47-9bd8-63845817669d", "gw1")
		if err != nil {
			t.Errorf("%s: %v", parts[1], err)
			continue
		}
		found := false
		for _, p := range c.Validate() {
			found = found || strings.Contains(p.Text, want)
		}
		if !found {
			t.Errorf("%s: accepted, want a problem about %q: %v", parts[1], want, c.Validate())
		}
	}
}

// Every list of objects the gateways have in common is carried into a
// gateway's view and back: one left out is lost with the next save (D227).
func TestEveryCommonListIsCarried(t *testing.T) {
	c := &Config{SchemaVersion: 1,
		PrefixLists:     []PrefixList{{Name: "PL", Entries: []PrefixEntry{{Prefix: "10.0.0.0/8"}}}},
		RouteMaps:       []RouteMap{{Name: "RM", Rules: []RouteMapRule{{}}}},
		ASPathLists:     []ASPathList{{Name: "AP", Entries: []ListEntry{{Value: "^65001_"}}}},
		CommunityLists:  []CommunityList{{Name: "CL", Entries: []ListEntry{{Value: "65001:100"}}}},
		BGPPeerProfiles: []BGPPeerProfile{{Name: "PP"}},
		BFDProfiles:     []BFDProfile{{Name: "BF"}},
	}
	notice := "Authorised staff only."
	c.LoginNotice = &notice
	c.LLDP = &LLDP{Enabled: true, Transmit: []string{"Mgmt"}}
	c.ClusterAddresses = &ClusterAddresses{VRID: 7}
	c.SNMP = &SNMP{Enabled: true, Managers: []string{"10.0.0.5"}, Users: []SNMPUser{{Name: "nms", AuthPassword: "authpass-1", PrivacyPassword: "privpass-1"}}}
	c.LoginImages = map[string]string{"logo": strings.Repeat("ab", 32)}
	s := (&Shared{}).with("u-1", "gw1", c)
	text, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseShared(text)
	if err != nil {
		t.Fatal(err)
	}
	v := back.View("u-1", "gw1")
	if v.LoginImages["logo"] != strings.Repeat("ab", 32) {
		t.Errorf("the pictures of the login page are lost:\n%s", text)
	}
	if v.ClusterAddresses == nil || v.ClusterAddresses.VRID != 7 {
		t.Errorf("the cluster addresses are lost:\n%s", text)
	}
	if v.LLDP == nil || !v.LLDP.Enabled || len(v.LLDP.Transmit) != 1 {
		t.Errorf("LLDP is lost:\n%s", text)
	}
	if v.SNMP == nil || !v.SNMP.Enabled || len(v.SNMP.Users) != 1 {
		t.Errorf("SNMP is lost:\n%s", text)
	}
	if v.LoginNotice == nil || *v.LoginNotice != notice {
		t.Errorf("the notice of the login page is lost:\n%s", text)
	}
	if len(v.PrefixLists) != 1 || len(v.RouteMaps) != 1 || len(v.ASPathLists) != 1 || len(v.CommunityLists) != 1 || len(v.BGPPeerProfiles) != 1 || len(v.BFDProfiles) != 1 {
		t.Errorf("a common list is lost:\n%s", text)
	}
}

// A text that is not YAML is said to be that, with the line (D277), and is
// not taken for a file in another format.
func TestSyntaxNamesTheLine(t *testing.T) {
	err := Syntax([]byte("schema_version: 2\nvpn_connections:\n  - name: a\n    comment: off: no ML-KEM here\n"))
	if err == nil || !strings.Contains(err.Error(), "line 4") || !strings.Contains(err.Error(), `put a value that contains ": " (a comment, for example) in quotes`) {
		t.Fatalf("%v", err)
	}
	if err := Syntax([]byte("schema_version: 2\nvpn_connections:\n  - name: a\n    comment: \"off: no ML-KEM here\"\n")); err != nil {
		t.Fatal(err)
	}
}

// Each gateway has its own web certificates (D346), in its section as its
// management settings are: a gateway's change leaves the other's alone,
// and either is named when a certificate is to be deleted.
func TestEachGatewayKeepsItsOwnWebCertificates(t *testing.T) {
	const file = `
schema_version: 2
virtual_routers: [{name: VR-01}]
gateways:
  - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d
    name: gw1
    management: {hostname: gw1}
    web_certificates: {classical: web-gw1, mldsa: web-pq}
  - uuid: 6a3f3c69-7b58-4281-91e5-21804272c91e
    name: gw2
`
	one, err := ParseFor([]byte(file), gw1, "gw1")
	if err != nil {
		t.Fatal(err)
	}
	if one.Web == nil || one.Web.Classical != "web-gw1" || one.Web.MLDSA != "web-pq" || len(one.Validate()) != 0 {
		t.Fatalf("gw1's view: %+v %v", one.Web, one.Validate())
	}
	two, _ := ParseFor([]byte(file), gw2, "gw2")
	if two.Web != nil {
		t.Fatalf("gw2's view: %+v", two.Web)
	}
	if got := two.WebUsers("web-pq"); len(got) != 1 || got[0] != "the web interface of gw1 (ML-DSA)" {
		t.Errorf("from gw2: %v", got)
	}
	if got := one.WebUsers("web-gw1"); len(got) != 1 || got[0] != "the web interface (classical)" {
		t.Errorf("from gw1: %v", got)
	}
	if one.WebUsers("other") != nil || len(two.WebOfEvery()) != 1 || two.WebOfEvery()["gw1"].MLDSA != "web-pq" {
		t.Errorf("WebOfEvery: %v", two.WebOfEvery())
	}
	// gw2 chooses its own; gw1's stays.
	two.Web = &WebCertificates{MLDSA: "web-pq2"}
	out, _ := two.Marshal()
	one, _ = ParseFor(out, gw1, "gw1")
	two, _ = ParseFor(out, gw2, "gw2")
	if one.Web.Classical != "web-gw1" || two.Web == nil || two.Web.MLDSA != "web-pq2" || two.Web.Classical != "" {
		t.Fatalf("after gw2's choice:\n%s", out)
	}
	// None chosen: nothing in the file.
	two.Web = &WebCertificates{}
	one.Web = nil
	out, _ = one.Marshal()
	if strings.Contains(string(out), "web-gw1") || !strings.Contains(string(out), "web-pq2") {
		t.Fatalf("after gw1's removal:\n%s", out)
	}
	// What is refused: a name that is none, the same certificate twice.
	for change, want := range map[string]string{
		"classical: web-gw1|classical: ../x": "is not the name of a certificate",
		"mldsa: web-pq|mldsa: web-gw1":       "is selected two times",
	} {
		parts := strings.SplitN(change, "|", 2)
		c, _ := ParseFor([]byte(strings.Replace(file, parts[0], parts[1], 1)), gw1, "gw1")
		found := false
		for _, p := range c.Validate() {
			found = found || strings.Contains(p.Text, want)
		}
		if !found {
			t.Errorf("%s: %v", parts[1], c.Validate())
		}
	}
}
