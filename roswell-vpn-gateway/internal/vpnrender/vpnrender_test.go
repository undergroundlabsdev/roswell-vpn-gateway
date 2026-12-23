// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vpnrender

import (
	"crypto"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/model"
	"roswell-vpn-gateway/internal/pki"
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
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0001
  - name: site-c
    outside_interface: OUT-0002
    local_address: 198.51.100.1
    peer_address: 198.51.100.9
    auth: {local: {method: psk}, peer: {method: psk}, psk: second-secret-key}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0012
  - name: off
    enabled: false
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.4
    auth: {local: {method: psk}, peer: {method: psk}, psk: third-secret-key}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0002
`

func cfg(t *testing.T, y string) *config.Config {
	t.Helper()
	c, err := config.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	var ps []config.Problem
	for _, p := range c.Validate() {
		// IKEv1 is refused at a commit (D328), but a running configuration
		// of an earlier release that has it is still rendered after the
		// upgrade, so its rendering stays tested.
		if !strings.Contains(p.Text, model.IKEv1Gone) {
			ps = append(ps, p)
		}
	}
	if len(ps) != 0 {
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
	// The VPN Connections that start by themselves, which vgwd keeps up
	// (D355).
	if !slices.Equal(insts[0].Starts, []string{"site-b"}) || !slices.Equal(insts[1].Starts, []string{"site-c"}) {
		t.Errorf("starts: %v %v", insts[0].Starts, insts[1].Starts)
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
		// when the peer closes the tunnel, the daemon starts nothing: vgwd
		// starts it again when it has none (D242, D355)
		"close_action": "trap"} {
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
	y := strings.Replace(base, "    ike_profile: p1-Roswell-Default\n    ipsec_profile: p2-Roswell-Default\n    tunnel_interface: TUN-0001\n",
		"    ike_profile: v1\n    ipsec_profile: p2-Roswell-Default\n    tunnel_interface: TUN-0001\n    proxy_id_family: both\n", 1)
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
	// nor is it kept up by vgwd (D355)
	if len(insts[0].Starts) != 0 {
		t.Fatalf("starts %v", insts[0].Starts)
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

// D333: a configuration of an earlier release that names a built-in by the
// baseline project's name, or a retired Suite B built-in, gives the IKE
// daemons exactly what the same profiles written out as its own give, the
// way 1.8.0 had them built in (DPD timeout included); and it is read as
// one that names the built-ins of now and holds the Suite B profiles as
// its own, which is how the next commit writes it.
func TestProfilesOfEarlierReleases(t *testing.T) {
	old := strings.Replace(base, "    ike_profile: p1-Roswell-Default\n    ipsec_profile: p2-Roswell-Default\n    tunnel_interface: TUN-0012\n",
		"    ike_profile: p1-NSA-SuiteB-GCM-256\n    ipsec_profile: p2-NSA-SuiteB-GCM-128\n    tunnel_interface: TUN-0012\n", 1)
	old = strings.ReplaceAll(strings.ReplaceAll(old, "p1-Roswell-Default", "p1-swanctl-tui-Default"), "p2-Roswell-Default", "p2-swanctl-tui-Default")
	if strings.Count(old, "swanctl-tui-Default") != 4 || !strings.Contains(old, "SuiteB-GCM-256") {
		t.Fatalf("fixture:\n%s", old)
	}
	written := strings.Replace(base, "ike_profiles:\n", `ike_profiles:
  - {name: p1-own-default, version: 2, encryption: [aes256], integrity: [sha256], dh: [ecp256, modp2048], lifetime: 8h, nat_traversal: true, fragmentation: true, dpd: {enabled: true, interval: 10s, timeout: 30s, action: restart}}
  - {name: p1-own-suiteb, version: 2, encryption: [aes256], integrity: [sha384], dh: [ecp384], lifetime: 8h, nat_traversal: true, fragmentation: true, dpd: {enabled: true, interval: 10s, timeout: 30s, action: restart}}
`, 1) + `ipsec_profiles:
  - {name: p2-own-default, protocol: esp, encryption: [aes256], integrity: [sha256], pfs_dh: ecp256, lifetime: 1h, anti_replay: {enabled: true, window: 4096}, copy_df: true, copy_tos: true}
  - {name: p2-own-suiteb, protocol: esp, encryption: [aes128gcm16], pfs_dh: ecp256, lifetime: 1h, anti_replay: {enabled: true, window: 4096}, copy_df: true, copy_tos: true}
`
	written = strings.Replace(written, "    ike_profile: p1-Roswell-Default\n    ipsec_profile: p2-Roswell-Default\n    tunnel_interface: TUN-0012\n",
		"    ike_profile: p1-own-suiteb\n    ipsec_profile: p2-own-suiteb\n    tunnel_interface: TUN-0012\n", 1)
	written = strings.ReplaceAll(strings.ReplaceAll(written, "p1-Roswell-Default", "p1-own-default"), "p2-Roswell-Default", "p2-own-default")

	c := cfg(t, old)
	got, err := Render(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, err := Render(cfg(t, written), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("%d instances, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Swanctl != want[i].Swanctl {
			t.Errorf("%s:\n%s\nwant:\n%s", want[i].Outside, got[i].Swanctl, want[i].Swanctl)
		}
	}
	// The copy keeps the anti-replay window the gateway gave the built-in.
	if !strings.Contains(got[1].Swanctl, "proposals = aes256-sha384-ecp384\n") || !strings.Contains(got[1].Swanctl, "esp_proposals = aes128gcm16-ecp256\n") ||
		!strings.Contains(got[1].Swanctl, "replay_window = 4096\n") {
		t.Errorf("Suite B:\n%s", got[1].Swanctl)
	}

	// As read: the names of now, and the Suite B profiles as its own.
	for _, v := range c.VPNConnections {
		wantIKE, wantESP := "p1-Roswell-Default", "p2-Roswell-Default"
		if v.Name == "site-c" {
			wantIKE, wantESP = "p1-NSA-SuiteB-GCM-256", "p2-NSA-SuiteB-GCM-128"
		}
		if v.IKEProfile != wantIKE || v.IPsecProfile != wantESP {
			t.Errorf("%s names %s and %s", v.Name, v.IKEProfile, v.IPsecProfile)
		}
	}
	if len(c.IKEProfiles) != 2 || c.IKEProfiles[1].Name != "p1-NSA-SuiteB-GCM-256" || len(c.IPsecProfiles) != 1 || c.IPsecProfiles[0].Name != "p2-NSA-SuiteB-GCM-128" ||
		!strings.Contains(c.IKEProfiles[1].Comment, "The gateway does not offer it now") || c.IPsecProfiles[0].AntiReplay.Window != ReplayWindow || c.IPsecProfiles[0].Builtin {
		t.Errorf("profiles of its own: %+v %+v", c.IKEProfiles, c.IPsecProfiles)
	}
	text, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(text), "swanctl-tui") || !strings.Contains(string(text), "name: p1-NSA-SuiteB-GCM-256") || !strings.Contains(string(text), "ike_profile: p1-Roswell-Default") {
		t.Errorf("as written:\n%s", text)
	}
	again := cfg(t, string(text))
	if len(again.IKEProfiles) != 2 || len(again.IPsecProfiles) != 1 {
		t.Errorf("read again: %+v %+v", again.IKEProfiles, again.IPsecProfiles)
	}

	// A configuration that defines a profile of an old name keeps it, and
	// its VPN Connections keep naming it.
	own := strings.Replace(old, "ike_profiles:\n", "ike_profiles:\n  - {name: p1-swanctl-tui-Default, version: 2, encryption: [aes128], integrity: [sha256], dh: [ecp256], lifetime: 1h}\n", 1)
	c = cfg(t, own)
	if c.VPNConnections[0].IKEProfile != "p1-swanctl-tui-Default" || c.IKE("p1-swanctl-tui-Default").Lifetime.D().Hours() != 1 || c.VPNConnections[0].IPsecProfile != "p2-Roswell-Default" {
		t.Errorf("own profile of an old name: %+v", c.VPNConnections[0])
	}
}

// D339: a configuration of an earlier release with a profile of its own
// under a name a built-in has taken since (D333) is read with that profile
// renamed and its VPN Connections following; one that named the built-in
// by its old name gets the built-in. It gives the IKE daemons what the
// release that wrote it gave, and is valid, so its next commit is not
// refused.
func TestOwnProfileOfABuiltinsName(t *testing.T) {
	const mine = "{version: 2, encryption: [aes128], integrity: [sha256], dh: [ecp256], lifetime: 1h, comment: Mine.}"
	const mineESP = "{protocol: esp, encryption: [aes128gcm16], pfs_dh: ecp384, lifetime: 1h, anti_replay: {enabled: true, window: 4096}, copy_df: true, copy_tos: true}"
	// site-b names its own profiles; site-c the built-ins, by their names
	// of before D333.
	old := strings.Replace(base, "ike_profiles:\n", "ike_profiles:\n  - "+strings.Replace(mine, "{", "{name: p1-Roswell-Default, ", 1)+"\n", 1) +
		"ipsec_profiles:\n  - " + strings.Replace(mineESP, "{", "{name: p2-Roswell-Default, ", 1) + "\n"
	old = strings.Replace(old, "    ike_profile: p1-Roswell-Default\n    ipsec_profile: p2-Roswell-Default\n    tunnel_interface: TUN-0012\n",
		"    ike_profile: p1-swanctl-tui-Default\n    ipsec_profile: p2-swanctl-tui-Default\n    tunnel_interface: TUN-0012\n", 1)
	// The same, with names that never were a built-in's.
	plain := strings.Replace(base, "ike_profiles:\n", "ike_profiles:\n  - "+strings.Replace(mine, "{", "{name: p1-mine, ", 1)+"\n", 1) +
		"ipsec_profiles:\n  - " + strings.Replace(mineESP, "{", "{name: p2-mine, ", 1) + "\n"
	plain = strings.Replace(plain, "    ike_profile: p1-Roswell-Default\n    ipsec_profile: p2-Roswell-Default\n    tunnel_interface: TUN-0001\n",
		"    ike_profile: p1-mine\n    ipsec_profile: p2-mine\n    tunnel_interface: TUN-0001\n", 1)

	c := cfg(t, old) // valid: cfg fails on any problem
	got, err := Render(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, err := Render(cfg(t, plain), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("%d instances, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Swanctl != want[i].Swanctl {
			t.Errorf("%s:\n%s\nwant:\n%s", want[i].Outside, got[i].Swanctl, want[i].Swanctl)
		}
	}
	if !strings.Contains(got[0].Swanctl, "proposals = aes128-sha256-ecp256\n") || !strings.Contains(got[1].Swanctl, "proposals = aes256-sha256-ecp256-modp2048\n") {
		t.Errorf("site-b must have its own profile, site-c the built-in:\n%s\n%s", got[0].Swanctl, got[1].Swanctl)
	}
	byName := map[string]config.VPNConnection{}
	for _, v := range c.VPNConnections {
		byName[v.Name] = v
	}
	if v := byName["site-b"]; v.IKEProfile != "p1-Roswell-Default-own" || v.IPsecProfile != "p2-Roswell-Default-own" {
		t.Errorf("site-b names %s and %s", v.IKEProfile, v.IPsecProfile)
	}
	if v := byName["site-c"]; v.IKEProfile != "p1-Roswell-Default" || v.IPsecProfile != "p2-Roswell-Default" {
		t.Errorf("site-c names %s and %s", v.IKEProfile, v.IPsecProfile)
	}
	if p := c.IKE("p1-Roswell-Default-own"); p == nil || p.Comment != "Mine. The old name was p1-Roswell-Default. A built-in profile has that name now" {
		t.Errorf("renamed IKE profile: %+v", p)
	}
	if p := c.IPsec("p2-Roswell-Default-own"); p == nil || p.Comment != "The old name was p2-Roswell-Default. A built-in profile has that name now" {
		t.Errorf("renamed IPSec profile: %+v", p)
	}
	// Written and read again, nothing more changes.
	text, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	again := cfg(t, string(text))
	if b, _ := again.Marshal(); string(b) != string(text) {
		t.Errorf("read again it changed:\n%s\nwas:\n%s", b, text)
	}
	// A name taken by the rename's first choice gets the next.
	taken := strings.Replace(old, "ike_profiles:\n", "ike_profiles:\n  - "+strings.Replace(mine, "{", "{name: p1-Roswell-Default-own, ", 1)+"\n", 1)
	if c := cfg(t, taken); c.IKE("p1-Roswell-Default-own-2") == nil || c.IKE("p1-Roswell-Default-own") == nil {
		t.Errorf("profiles: %+v", c.IKEProfiles)
	}
	// A new profile under a built-in's name is still refused.
	fresh := cfg(t, plain)
	fresh.IKEProfiles[1].Name = "p1-Roswell-Default"
	refused := false
	for _, p := range fresh.Validate() {
		refused = refused || strings.Contains(p.Text, "this is the name of a built-in profile")
	}
	if !refused {
		t.Error("a profile of one's own under a built-in's name was accepted")
	}
	// So is one in a file under the name of a built-in that always had it.
	other, err := config.Parse([]byte(strings.Replace(plain, "name: p1-mine", "name: p1-NIST-SP800-77r1", 1)))
	if err != nil {
		t.Fatal(err)
	}
	refused = false
	for _, p := range other.Validate() {
		refused = refused || p.Where == "IKE Crypto Profile p1-NIST-SP800-77r1" && strings.Contains(p.Text, "this is the name of a built-in profile")
	}
	if !refused {
		t.Errorf("a profile of one's own under a built-in's name was accepted: %v", other.Validate())
	}
}

// A VPN Connection whose own certificate is ML-DSA holds its peer to
// ML-DSA (D346): every signature in the peer's chain and its IKE signature,
// of any level, and ML-DSA-87 alone under a CNSA 2.0 profile. Any other
// VPN Connection is rendered as before, "auth = pubkey".
func TestMLDSAPeerConstraint(t *testing.T) {
	keyOf := map[string]crypto.PublicKey{}
	for name, kt := range map[string]pki.KeyType{"gw-pq": pki.MLDSA87, "gw-pq65": pki.MLDSA65, "gw-ec": pki.ECDSAP256} {
		k, err := pki.GenerateKey(kt)
		if err != nil {
			t.Fatal(err)
		}
		keyOf[name] = k.Public()
	}
	keys := func(name string) crypto.PublicKey { return keyOf[name] }
	remote := func(auth, profile string, keys CertKeys) string {
		t.Helper()
		y := strings.Replace(base, "auth: {local: {method: psk}, peer: {method: psk}, psk: first-secret-key}", auth, 1)
		y = strings.Replace(y, "ike_profile: p1-Roswell-Default\n    ipsec_profile: p2-Roswell-Default\n    tunnel_interface: TUN-0001",
			"ike_profile: "+profile+"\n    ipsec_profile: p2-Roswell-Default\n    tunnel_interface: TUN-0001", 1)
		insts, err := RenderFor(cfg(t, y), nil, keys, nil)
		if err != nil {
			t.Fatal(err)
		}
		root, err := swanconf.Parse(insts[0].Swanctl)
		if err != nil {
			t.Fatalf("not swanctl syntax: %v\n%s", err, insts[0].Swanctl)
		}
		v, _ := root.Get("connections").Get("site-b").Get("remote").Value("auth")
		return v
	}
	certs := func(local string) string {
		return "auth: {local: {method: certificate, cert: " + local + "}, peer: {method: certificate, ca: lab-ca}}"
	}
	for _, c := range []struct {
		auth, profile string
		keys          CertKeys
		want          string
	}{
		{certs("gw-pq"), "p1-NIST-SP800-77r1", keys, "mldsa44-identity-mldsa65-identity-mldsa87-identity"},
		{certs("gw-pq65"), "p1-Roswell-PQ-Hybrid", keys, "mldsa44-identity-mldsa65-identity-mldsa87-identity"},
		{certs("gw-pq"), "p1-NSA-CNSA2-GCM-256", keys, "mldsa87-identity"},
		{certs("gw-pq65"), "p1-NSA-CNSA2-GCM-256", keys, "mldsa87-identity"},
		{certs("gw-ec"), "p1-NSA-CNSA2-GCM-256", keys, "pubkey"},
		{certs("unknown"), "p1-NIST-SP800-77r1", keys, "pubkey"},
		{certs("gw-pq"), "p1-NIST-SP800-77r1", nil, "pubkey"},
		{"auth: {local: {method: psk}, peer: {method: psk}, psk: first-secret-key}", "p1-NSA-CNSA2-GCM-256", keys, "psk"},
	} {
		if got := remote(c.auth, c.profile, c.keys); got != c.want {
			t.Errorf("%s, %s: auth = %q, want %q", c.auth, c.profile, got, c.want)
		}
	}
	// Our own side is unchanged: the scheme follows its key.
	y := strings.Replace(base, "auth: {local: {method: psk}, peer: {method: psk}, psk: first-secret-key}", certs("gw-pq"), 1)
	insts, _ := RenderFor(cfg(t, y), nil, keys, nil)
	root, _ := swanconf.Parse(insts[0].Swanctl)
	if v, _ := root.Get("connections").Get("site-b").Get("local").Value("auth"); v != "pubkey" {
		t.Errorf("local auth = %q", v)
	}
	var cnsa2 int
	for _, p := range model.BuiltinIKEProfiles() {
		if p.CNSA2() {
			cnsa2++
			if p.Name != "p1-NSA-CNSA2-GCM-256" {
				t.Errorf("%s taken for CNSA 2.0", p.Name)
			}
		}
	}
	if cnsa2 != 1 {
		t.Errorf("%d built-in CNSA 2.0 profiles", cnsa2)
	}
}
