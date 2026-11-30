// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vpnrender

import (
	"net/netip"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/swanconf"
)

const base = `
interfaces:
  - {label: OUT-0001, addresses: [192.0.2.1/24, "2001:db8::1/64"]}
  - {label: OUT-0002, addresses: [198.51.100.1/24]}
virtual_routers: [{name: VR-01}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01}
  - {id: 2, virtual_router: VR-01}
  - {id: 12, virtual_router: VR-01}
ike_profiles:
  - {name: v1, version: 1, encryption: [aes256], integrity: [sha256], dh: [modp2048], lifetime: 8h}
vpn_connections:
  - name: site-b
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.3
    auth: {local: {method: psk}, peer: {method: psk}, psk: first-secret-key}
    ike_profile: p1-swanctl-tui-Default
    ipsec_profile: p2-swanctl-tui-Default
    tunnel_interface: TUN-0001
  - name: site-c
    outside_interface: OUT-0002
    local_address: 198.51.100.1
    peer_address: 198.51.100.9
    auth: {local: {method: psk}, peer: {method: psk}, psk: second-secret-key}
    ike_profile: p1-swanctl-tui-Default
    ipsec_profile: p2-swanctl-tui-Default
    tunnel_interface: TUN-0012
  - name: off
    enabled: false
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.4
    auth: {local: {method: psk}, peer: {method: psk}, psk: third-secret-key}
    ike_profile: p1-swanctl-tui-Default
    ipsec_profile: p2-swanctl-tui-Default
    tunnel_interface: TUN-0002
`

func cfg(t *testing.T, y string) *config.Config {
	t.Helper()
	c, err := config.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("test configuration is invalid: %v", ps)
	}
	return c
}

func TestSplitByOutsideInterface(t *testing.T) {
	insts, err := Render(cfg(t, base), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(insts) != 2 || insts[0].Outside != "OUT-0001" || insts[1].Outside != "OUT-0002" {
		t.Fatalf("instances: %+v", insts)
	}
	a, b := insts[0].Swanctl, insts[1].Swanctl
	// Each instance holds its own VPN Connection and its own secret only.
	if !strings.Contains(a, "site-b {") || strings.Contains(a, "site-c") || strings.Contains(a, "second-secret-key") {
		t.Errorf("OUT-0001:\n%s", a)
	}
	if !strings.Contains(b, "site-c {") || strings.Contains(b, "site-b") || strings.Contains(b, "first-secret-key") {
		t.Errorf("OUT-0002:\n%s", b)
	}
	// A disabled VPN Connection is nowhere.
	if strings.Contains(a+b, "192.0.2.4") || strings.Contains(a+b, "third-secret-key") {
		t.Error("a disabled VPN Connection was rendered")
	}
	// The text is valid swanctl syntax with the expected values.
	root, err := swanconf.Parse(a)
	if err != nil {
		t.Fatalf("not swanctl syntax: %v\n%s", err, a)
	}
	conn := root.Get("connections").Get("site-b")
	for k, want := range map[string]string{"version": "2", "local_addrs": "192.0.2.1", "remote_addrs": "192.0.2.3", "mobike": "no", "keyingtries": "0"} {
		if got, _ := conn.Value(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	child := conn.Get("children").Get("site-b")
	for k, want := range map[string]string{"if_id_in": "1", "if_id_out": "1", "replay_window": "4096",
		"local_ts": "0.0.0.0/0", "remote_ts": "0.0.0.0/0", "start_action": "trap|start",
		// when the peer closes the tunnel, this gateway starts it again (D242)
		"close_action": "start"} {
		if got, _ := child.Value(k); got != want {
			t.Errorf("child %s = %q, want %q", k, got, want)
		}
	}
	if id, _ := root.Get("connections").Get("site-b").Get("local").Value("id"); id != "192.0.2.1" {
		t.Errorf("a blank local ID must be the Local Address, got %q", id)
	}
	if got, _ := swanconf.Parse(b); got == nil {
		t.Error("OUT-0002 is not swanctl syntax")
	} else if v, _ := got.Get("connections").Get("site-c").Get("children").Get("site-c").Value("if_id_in"); v != "12" {
		t.Errorf("if_id of TUN-0012 = %q", v)
	}
}

func with(t *testing.T, add string) *config.VPNConnection {
	t.Helper()
	y := strings.Replace(base, "    tunnel_interface: TUN-0001\n", "    tunnel_interface: TUN-0001\n"+add, 1)
	c := cfg(t, y)
	return &c.VPNConnections[0]
}

func TestChildrenIKEv2(t *testing.T) {
	// Both families, IPv4 Local Address: IPv4 first.
	p := Children(with(t, "    proxy_id_family: both\n"), true, 2)
	if len(p) != 1 || strings.Join(p[0].Local, ",") != "0.0.0.0/0,::/0" || strings.Join(p[0].Remote, ",") != "0.0.0.0/0,::/0" {
		t.Fatalf("%+v", p)
	}
	// IPv6 Local Address: IPv6 first.
	p = Children(with(t, "    proxy_id_family: both\n"), false, 2)
	if strings.Join(p[0].Local, ",") != "::/0,0.0.0.0/0" {
		t.Fatalf("%+v", p)
	}
	// A list blank on one side only is "any" of the family on that side.
	p = Children(with(t, "    proxy_id_local: [10.1.0.0/16, 10.2.0.0/16]\n"), true, 2)
	if strings.Join(p[0].Local, ",") != "10.1.0.0/16,10.2.0.0/16" || strings.Join(p[0].Remote, ",") != "0.0.0.0/0" {
		t.Fatalf("%+v", p)
	}
	// Both, with entries of one family only: the other family is "any".
	p = Children(with(t, "    proxy_id_family: both\n    proxy_id_local: [10.1.0.0/16]\n"), true, 2)
	if strings.Join(p[0].Local, ",") != "10.1.0.0/16,::/0" {
		t.Fatalf("%+v", p)
	}
}

func TestChildrenIKEv1OnePerPair(t *testing.T) {
	p := Children(with(t, "    proxy_id_family: both\n"), true, 1)
	if len(p) != 2 || p[0].Local[0] != "0.0.0.0/0" || p[1].Local[0] != "::/0" || p[1].Remote[0] != "::/0" {
		t.Fatalf("%+v", p)
	}
	p = Children(with(t, "    proxy_id_local: [10.1.0.0/16, 10.2.0.0/16]\n    proxy_id_remote: [10.9.0.0/16, 10.8.0.0/16]\n"), true, 1)
	if len(p) != 4 {
		t.Fatalf("two by two entries must give four children: %+v", p)
	}
	for _, c := range p {
		if len(c.Local) != 1 || len(c.Remote) != 1 {
			t.Fatalf("an IKEv1 child with more than one pair: %+v", c)
		}
	}
}

func TestIKEv1RendersOneChildPerPair(t *testing.T) {
	y := strings.Replace(base, "    ike_profile: p1-swanctl-tui-Default\n    ipsec_profile: p2-swanctl-tui-Default\n    tunnel_interface: TUN-0001\n",
		"    ike_profile: v1\n    ipsec_profile: p2-swanctl-tui-Default\n    tunnel_interface: TUN-0001\n    proxy_id_family: both\n", 1)
	insts, err := Render(cfg(t, y), nil)
	if err != nil {
		t.Fatal(err)
	}
	root, err := swanconf.Parse(insts[0].Swanctl)
	if err != nil {
		t.Fatal(err)
	}
	conn := root.Get("connections").Get("site-b")
	if v, _ := conn.Value("version"); v != "1" {
		t.Fatalf("version %q", v)
	}
	kids := conn.Get("children").Sections()
	if len(kids) != 2 {
		t.Fatalf("%d children, want 2", len(kids))
	}
	// One connection, two children, both on the same Tunnel Interface.
	for i, want := range []string{"0.0.0.0/0", "::/0"} {
		if ts, _ := kids[i].Value("local_ts"); ts != want {
			t.Errorf("child %d local_ts %q, want %q", i, ts, want)
		}
		if id, _ := kids[i].Value("if_id_in"); id != "1" {
			t.Errorf("child %d if_id %q", i, id)
		}
	}
	if len(root.Get("connections").Sections()) != 1 {
		t.Error("the split must be into children, not connections (D112)")
	}
}

func TestOutsideInterfaceWithoutVPN(t *testing.T) {
	c := cfg(t, base)
	c.VPNConnections = c.VPNConnections[:1]
	insts, _ := Render(c, nil)
	if len(insts) != 2 || len(insts[1].Connections) != 0 {
		t.Fatalf("%+v", insts)
	}
	if _, err := swanconf.Parse(insts[1].Swanctl); err != nil {
		t.Fatalf("an empty instance must still be valid: %v", err)
	}
}

func TestWaitingConnectionDoesNotInitiate(t *testing.T) {
	y := strings.Replace(base, "    tunnel_interface: TUN-0001\n", "    tunnel_interface: TUN-0001\n    negotiation: wait\n", 1)
	insts, err := Render(cfg(t, y), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(insts[0].Swanctl, "trap") || strings.Contains(insts[0].Swanctl, "keyingtries") || strings.Contains(insts[0].Swanctl, "close_action") {
		t.Fatalf("a VPN Connection that waits for its peer must not initiate:\n%s", insts[0].Swanctl)
	}
}

func TestPeerHostName(t *testing.T) {
	y := strings.Replace(base, "peer_address: 192.0.2.3", "peer_address: vpn.example.com", 1)
	c := cfg(t, y)
	// Not resolved yet: the VPN Connection is left out, not written with a name.
	insts, err := Render(c, func(string, bool) (netip.Addr, bool) { return netip.Addr{}, false })
	if err != nil {
		t.Fatal(err)
	}
	if len(insts[0].Connections) != 0 || len(insts[0].Unresolved) != 1 || strings.Contains(insts[0].Swanctl, "example.com") {
		t.Fatalf("%+v", insts[0])
	}
	// Resolved: the address is written, never the name; the peer's ID is the name.
	var asked []string
	insts, err = Render(c, func(host string, v4 bool) (netip.Addr, bool) {
		asked = append(asked, host)
		if !v4 {
			t.Error("the Local Address is IPv4, so an IPv4 address must be asked for")
		}
		return netip.MustParseAddr("198.51.100.7"), true
	})
	if err != nil {
		t.Fatal(err)
	}
	root, err := swanconf.Parse(insts[0].Swanctl)
	if err != nil {
		t.Fatal(err)
	}
	conn := root.Get("connections").Get("site-b")
	if v, _ := conn.Value("remote_addrs"); v != "198.51.100.7" {
		t.Fatalf("remote_addrs = %q", v)
	}
	if id, _ := conn.Get("remote").Value("id"); id != "vpn.example.com" {
		t.Fatalf("peer ID = %q", id)
	}
	if strings.Contains(insts[0].Swanctl, "remote_addrs = vpn") || len(asked) != 1 {
		t.Fatalf("a host name reached the daemon's configuration, or the lookup count is wrong: %v", asked)
	}
}

func TestAddressObjectsAreReplacedByTheirValues(t *testing.T) {
	y := strings.Replace(base, "    peer_address: 192.0.2.3\n", "    peer_address: site-b-gw\n", 1)
	y = strings.Replace(y, "    tunnel_interface: TUN-0001\n", "    tunnel_interface: TUN-0001\n    proxy_id_local: [our-lan, 10.7.0.0/16]\n    proxy_id_remote: [their-host]\n", 1)
	y += `addresses:
  - {name: site-b-gw, value: 192.0.2.3}
  - {name: our-lan, value: 10.1.0.0/16}
  - {name: their-host, value: 10.9.0.5}
`
	insts, err := Render(cfg(t, y), nil)
	if err != nil {
		t.Fatal(err)
	}
	conf := insts[0].Swanctl
	for _, want := range []string{"remote_addrs = 192.0.2.3", "local_ts = 10.1.0.0/16,10.7.0.0/16", "remote_ts = 10.9.0.5/32"} {
		if !strings.Contains(conf, want) {
			t.Errorf("lacks %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "site-b-gw") || strings.Contains(conf, "our-lan") {
		t.Errorf("an object's name reached strongSwan:\n%s", conf)
	}
	// A peer named by an object that holds a host name is resolved like
	// one written into the VPN Connection.
	y = strings.Replace(y, "value: 192.0.2.3", "value: gw.example.net", 1)
	asked := ""
	insts, err = Render(cfg(t, y), func(host string, v4 bool) (netip.Addr, bool) {
		asked = host
		return netip.MustParseAddr("192.0.2.77"), true
	})
	if err != nil || asked != "gw.example.net" || !strings.Contains(insts[0].Swanctl, "remote_addrs = 192.0.2.77") || !strings.Contains(insts[0].Swanctl, "gw.example.net") {
		t.Errorf("asked %q, %v:\n%s", asked, err, insts[0].Swanctl)
	}
}

func TestTheGatewaysCertificateIsAlwaysSent(t *testing.T) {
	// With a pre-shared key there is nothing to send.
	insts, err := Render(cfg(t, base), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(insts[0].Swanctl, "send_cert") {
		t.Fatalf("a pre-shared key connection speaks of certificates:\n%s", insts[0].Swanctl)
	}
	// With a certificate it is sent whether or not the peer asks (D171).
	y := strings.Replace(base, "auth: {local: {method: psk}, peer: {method: psk}, psk: first-secret-key}",
		"auth: {local: {method: certificate, cert: gw1}, peer: {method: certificate, ca: lab-ca}}", 1)
	if insts, err = Render(cfg(t, y), nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(insts[0].Swanctl, "send_cert = always") {
		t.Fatalf("the certificate is sent only when asked for:\n%s", insts[0].Swanctl)
	}
}

// Every address of the peer is written, the first first (D300); a host
// name with no address yet is left out until it has one.
func TestSeveralPeerAddresses(t *testing.T) {
	y := strings.Replace(base, "    peer_address: 192.0.2.3\n", "    peer_address: [vpn.example.com, 192.0.2.5, 192.0.2.3]\n    peer_id: {type: fqdn, value: peer.example.net}\n", 1)
	c := cfg(t, y)
	addrs := func(resolve func(string, bool) (netip.Addr, bool)) string {
		t.Helper()
		insts, err := Render(c, resolve)
		if err != nil {
			t.Fatal(err)
		}
		root, err := swanconf.Parse(insts[0].Swanctl)
		if err != nil {
			t.Fatal(err)
		}
		conn := root.Get("connections").Get("site-b")
		if id, _ := conn.Get("remote").Value("id"); id != "peer.example.net" {
			t.Fatalf("peer ID = %q", id)
		}
		v, _ := conn.Value("remote_addrs")
		return v
	}
	if v := addrs(func(string, bool) (netip.Addr, bool) { return netip.MustParseAddr("192.0.2.4"), true }); v != "192.0.2.4, 192.0.2.5, 192.0.2.3" {
		t.Errorf("remote_addrs = %q", v)
	}
	if v := addrs(func(string, bool) (netip.Addr, bool) { return netip.Addr{}, false }); v != "192.0.2.5, 192.0.2.3" {
		t.Errorf("without the host name: remote_addrs = %q", v)
	}
	// A name that resolves to an address already in the list is written once.
	if v := addrs(func(string, bool) (netip.Addr, bool) { return netip.MustParseAddr("192.0.2.3"), true }); v != "192.0.2.3, 192.0.2.5" {
		t.Errorf("remote_addrs = %q", v)
	}
}
