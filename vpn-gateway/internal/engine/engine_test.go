// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/vpnrender"
)

type sup struct {
	run map[string]string
	log []string
}

func (s *sup) Ensure(name string, argv, _ []string) bool {
	cmd := strings.Join(argv, " ")
	if s.run[name] == cmd {
		return false
	}
	s.run[name] = cmd
	s.log = append(s.log, "start "+name)
	return true
}
func (s *sup) Stop(name string) { delete(s.run, name); s.log = append(s.log, "stop "+name) }
func (s *sup) Names() []string {
	var out []string
	for n := range s.run {
		out = append(out, n)
	}
	return out
}

const cfgText = `
interfaces:
  - {label: OUT-0001, addresses: [192.0.2.1/24], gateways: [192.0.2.254]}
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
virtual_routers:
  - name: VR-01
    static_routes:
      - {destination: 10.203.10.0/24, next_hop: interface, interface: TUN-0001}
      - {destination: 10.99.0.0/16, next_hop: interface, interface: TUN-0002}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01}
vpn_connections:
  - name: site-b
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.3
    auth: {local: {method: psk}, peer: {method: psk}, psk: correct-horse-battery}
    ike_profile: p1-swanctl-tui-Default
    ipsec_profile: p2-swanctl-tui-Default
    tunnel_interface: TUN-0001
`

func setup(t *testing.T) (*Engine, *platform.Fake, *sup, *config.Config, *localstate.State) {
	t.Helper()
	f := platform.NewFake()
	for i, n := range []string{"enX0", "enX1", "enX2", "enX3"} {
		f.PortList = append(f.PortList, platform.Port{Name: n, MAC: "02:00:00:00:00:0" + string(rune('0'+i)), InDefault: true})
	}
	f.PortList[0].AdminUp, f.PortList[0].LinkUp, f.PortList[0].DefaultRoute = true, true, true
	st := &localstate.State{Labels: map[string]localstate.Assignment{
		"Mgmt":     {Device: "enX0", MAC: "02:00:00:00:00:00"},
		"OUT-0001": {Device: "enX1", MAC: "02:00:00:00:00:01"},
		"IN-0001":  {Device: "enX2", MAC: "02:00:00:00:00:02"},
	}}
	c, err := config.Parse([]byte(cfgText))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	s := &sup{run: map[string]string{}}
	return &Engine{P: f, Sup: s}, f, s, c, st
}

// IKE and ESP are let in from every address of a peer (D300).
func TestFilterTakesEveryPeerAddress(t *testing.T) {
	e, f, _, _, st := setup(t)
	c, err := config.Parse([]byte(strings.Replace(cfgText, "    peer_address: 192.0.2.3\n", "    peer_address: [192.0.2.3, 198.51.100.20]\n    peer_id: {type: fqdn, value: peer.example.net}\n", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	if _, err := e.Apply(context.Background(), c, st); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.FilterText, "ip saddr { 192.0.2.3, 198.51.100.20 } udp dport { 500, 4500 } counter accept") ||
		!strings.Contains(f.FilterText, "ip saddr { 192.0.2.3, 198.51.100.20 } meta l4proto esp counter accept") {
		t.Fatalf("filter:\n%s", f.FilterText)
	}
	if conf := f.IKEConf[platform.Instance{Kind: platform.Outside, Number: 1}]; !strings.Contains(conf, "remote_addrs = 192.0.2.3, 198.51.100.20") {
		t.Fatalf("%s", conf)
	}
}

func TestApply(t *testing.T) {
	e, f, s, c, st := setup(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	ports, _ := f.Ports(ctx)
	if !ports[0].InDefault || ports[0].In != nil {
		t.Fatal("the management interface was touched")
	}
	if ports[1].In.Label() != "VR-OUT-0001" || ports[2].In.Label() != "VR-01" || ports[3].In.Label() != "VR-HOLD" {
		t.Fatalf("placement: %s %s %s", ports[1].In.Label(), ports[2].In.Label(), ports[3].In.Label())
	}
	// TUN-0001 is used, TUN-0002 is not: one device, and the route through
	// the unused one is not applied.
	if tun, _ := f.Tunnels(ctx); len(tun) != 1 || tun[0] != 1 {
		t.Fatalf("tunnel devices %v", tun)
	}
	if !strings.Contains(f.Tun[1], "VR-01 via VR-OUT-0001") {
		t.Fatalf("tunnel 1: %s", f.Tun[1])
	}
	// Routes go to the routing daemon, not into the kernel directly.
	for _, want := range []string{"vrf VR-01\n ip route 10.203.10.0/24 TUN-0001 10\nexit-vrf", "vrf VR-OUT-0001\n ip route 0.0.0.0/0 192.0.2.254 enX1\nexit-vrf"} {
		if !strings.Contains(f.Routing, want) {
			t.Fatalf("routing configuration lacks %q:\n%s", want, f.Routing)
		}
	}
	if strings.Contains(f.Routing, "10.99.0.0") {
		t.Fatal("a route through the unused TUN-0002 was given to the routing daemon")
	}
	// The filter lets IKE in from the configured peer and from nobody else.
	if !strings.Contains(f.FilterText, `iifname "VR-OUT-0001" jump outside_1`) || !strings.Contains(f.FilterText, "ip saddr { 192.0.2.3 } udp dport { 500, 4500 } counter accept") ||
		!strings.Contains(f.FilterText, `iifname != "enX0" notrack`) {
		t.Fatalf("filter:\n%s", f.FilterText)
	}
	if len(f.IKERun) != 1 || !f.IKERun["VR-OUT-0001"] {
		t.Fatalf("IKE daemons: %v", f.IKERun)
	}
	conf := f.IKEConf[platform.Instance{Kind: platform.Outside, Number: 1}]
	if !strings.HasPrefix(conf, "[enX1]") || !strings.Contains(conf, "site-b {") {
		t.Fatalf("IKE configuration:\n%s", conf)
	}

	// A second run changes nothing in the kernel and restarts nothing.
	f.Log, s.log = nil, nil
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	for _, l := range f.Log {
		if !strings.HasPrefix(l, "write ike") && !strings.HasPrefix(l, "load ike") {
			t.Errorf("second run changed the system: %s", l)
		}
	}
	if len(s.log) != 0 {
		t.Errorf("second run restarted a daemon: %v", s.log)
	}
}

func TestDisablingAVPNRemovesItsTunnelAndDaemon(t *testing.T) {
	e, f, _, c, st := setup(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	c.VPNConnections[0].Enabled = new(bool)
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if tun, _ := f.Tunnels(ctx); len(tun) != 0 {
		t.Fatalf("tunnel devices left: %v", tun)
	}
	// A disabled VPN Connection's peer is no longer let in.
	if strings.Contains(f.FilterText, "192.0.2.3") {
		t.Fatalf("the filter still accepts the peer of a disabled VPN Connection:\n%s", f.FilterText)
	}
	if len(f.IKERun) != 0 {
		t.Fatalf("IKE daemon left running: %v", f.IKERun)
	}
	if strings.Contains(f.Routing, "TUN-0001") {
		t.Fatalf("route through an unused Tunnel Interface applied:\n%s", f.Routing)
	}
}

func TestDanglingLabelRefusesTheCommit(t *testing.T) {
	e, f, _, c, st := setup(t)
	delete(st.Labels, "IN-0001")
	_, err := e.Apply(context.Background(), c, st)
	if err == nil || !strings.Contains(err.Error(), "IN-0001") {
		t.Fatalf("err = %v", err)
	}
	if len(f.Log) != 0 {
		t.Fatalf("the system changed although the commit was refused: %v", f.Log)
	}
	st.Labels["IN-0001"] = localstate.Assignment{Device: "enX2", MAC: "02:00:00:00:00:99"}
	if _, err := e.Apply(context.Background(), c, st); err == nil || !strings.Contains(err.Error(), "different card") {
		t.Fatalf("err = %v", err)
	}
}

func TestRemovedInterfaceReturnsToHold(t *testing.T) {
	e, f, _, c, st := setup(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	// IN-0001 leaves the configuration.
	c.Interfaces = c.Interfaces[:1]
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	ports, _ := f.Ports(ctx)
	if ports[2].In.Label() != "VR-HOLD" || len(ports[2].Addrs) != 0 {
		t.Fatalf("enX2 is in %s with %v", ports[2].In.Label(), ports[2].Addrs)
	}
}

func TestCredentialsGoOnlyToTheInstanceThatUsesThem(t *testing.T) {
	e, f, _, c, st := setup(t)
	c.VPNConnections[0].Auth.Local.Method, c.VPNConnections[0].Auth.Local.Cert = "certificate", "gw1"
	c.VPNConnections[0].Auth.Peer.Method, c.VPNConnections[0].Auth.Peer.CA = "certificate", "lab-ca"
	c.VPNConnections[0].Auth.PSK = ""
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	var asked []string
	e.Creds = func(inst vpnrender.Instance) (map[string][]byte, error) {
		asked = append(asked, inst.Outside+":"+strings.Join(inst.LocalCerts, ",")+":"+strings.Join(inst.CAs, ","))
		return map[string][]byte{"x509/gw1.pem": nil, "private/gw1.pem": nil, "x509ca/lab-ca.pem": nil}, nil
	}
	if _, err := e.Apply(context.Background(), c, st); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "OUT-0001:gw1:lab-ca" {
		t.Fatalf("asked for %v", asked)
	}
	if strings.Join(f.IKECreds, " ") != "private/gw1.pem x509/gw1.pem x509ca/lab-ca.pem" {
		t.Fatalf("handed over %v", f.IKECreds)
	}
}

func TestVLANsAndLoopbacks(t *testing.T) {
	e, f, _, _, st := setup(t)
	// Two VLANs of this machine, each an interface with a label of its own
	// (D189, D201): one Outside, one Inside.
	st.VLANs = []localstate.VLAN{{Parent: "enX1", ID: 606, Device: "enX1.606"}, {Parent: "enX3", ID: 2011, Device: "enX3.2011"}}
	st.Labels["OUT-0606"] = localstate.Assignment{Device: "enX1.606", MAC: "02:00:00:00:00:01"}
	st.Labels["IN-2011"] = localstate.Assignment{Device: "enX3.2011", MAC: "02:00:00:00:00:03"}
	c, err := config.Parse([]byte(`
interfaces:
  - {label: OUT-0001, addresses: [192.0.2.1/24]}
  - {label: OUT-0606, addresses: [198.51.100.1/24], gateways: [198.51.100.254]}
  - {label: IN-2011, virtual_router: VR-07, addresses: [10.7.0.1/24]}
loopbacks:
  - {id: 1, virtual_router: VR-01, addresses: [10.255.0.1/32]}
virtual_routers: [{name: VR-01}, {name: VR-07}]
tunnel_interfaces: [{id: 1, virtual_router: VR-07}]
vpn_connections:
  - name: tenant
    outside_interface: OUT-0606
    local_address: 198.51.100.1
    peer_address: 198.51.100.9
    auth: {local: {method: psk}, peer: {method: psk}, psk: correct-horse-battery}
    ike_profile: p1-swanctl-tui-Default
    ipsec_profile: p2-swanctl-tui-Default
    tunnel_interface: TUN-0001
`))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	ctx := context.Background()
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if f.Made["enX1.606"] == "" || f.Made["enX3.2011"] == "" || f.Made["LO-0001"] != "in VR-01 [10.255.0.1/32]" {
		t.Fatalf("made devices: %v", f.Made)
	}
	where := map[string]string{}
	ports, _ := f.Ports(ctx)
	for _, p := range ports {
		if p.In != nil {
			where[p.Name] = p.In.Label()
		}
	}
	// Each VLAN is where its own label puts it; enX3 only carries a VLAN
	// and is unused itself.
	if where["enX1.606"] != "VR-OUT-0606" || where["enX3.2011"] != "VR-07" || where["enX3"] != "VR-HOLD" || where["enX1"] != "VR-OUT-0001" {
		t.Fatalf("placement: %v", where)
	}
	// The VPN Connection on the Outside VLAN is in that label's own daemon.
	conf := f.IKEConf[platform.Instance{Kind: platform.Outside, Number: 606}]
	if !strings.HasPrefix(conf, "[enX1.606]") || !strings.Contains(conf, "tenant {") {
		t.Fatalf("IKE configuration:\n%s", conf)
	}
	if !strings.Contains(f.Routing, "vrf VR-OUT-0606\n ip route 0.0.0.0/0 198.51.100.254 enX1.606\nexit-vrf") {
		t.Fatalf("routing:\n%s", f.Routing)
	}
	if !strings.Contains(f.Tun[1], "VR-07 via VR-OUT-0606") {
		t.Fatalf("tunnel: %s", f.Tun[1])
	}
	// The loopback leaves the configuration: its device goes. The VLANs
	// are the machine's own and stay, unused.
	c.Interfaces, c.Loopbacks, c.VPNConnections = c.Interfaces[:1], nil, nil
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if _, left := f.Made["LO-0001"]; left || len(f.Made) != 2 {
		t.Fatalf("devices: %v", f.Made)
	}
	// VR-07 left with them; VR-01 stays, although nothing is in it, as
	// every gateway has it from the install on.
	c.VirtualRouters = c.VirtualRouters[:1]
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if f.Have[platform.Instance{Kind: platform.VPN, Number: 7}] || !f.Have[platform.Instance{Kind: platform.VPN, Number: 1}] {
		t.Fatalf("instances: %v", f.Have)
	}
}

func TestALabelOnNoInterfaceIsDangling(t *testing.T) {
	e, _, _, _, st := setup(t)
	c, _ := config.Parse([]byte("interfaces:\n  - {label: IN-0009, virtual_router: VR-01}\nvirtual_routers: [{name: VR-01}]\n"))
	_, err := e.Apply(context.Background(), c, st)
	if err == nil || !strings.Contains(err.Error(), "IN-0009 (not assigned") {
		t.Fatalf("err = %v", err)
	}
}

// A VLAN sub-interface of this machine is a device of its own that takes a
// label like an Ethernet interface (D189).
func TestApplyVLANSubInterface(t *testing.T) {
	e, f, _, _, st := setup(t)
	ctx := context.Background()
	c, err := config.Parse([]byte(strings.Replace(cfgText, "virtual_routers:", "  - {label: IN-0002, virtual_router: VR-01, addresses: [10.202.20.1/24]}\nvirtual_routers:", 1)))
	if err != nil {
		t.Fatal(err)
	}
	st.VLANs = []localstate.VLAN{{Parent: "enX3", ID: 2011, Device: "enX3.2011"}, {Parent: "enX3", ID: 2012, Device: "enX3.2012"}}
	st.Labels["IN-0002"] = localstate.Assignment{Device: "enX3.2011", MAC: "02:00:00:00:00:03"}
	for i := 0; i < 2; i++ { // twice: what is there is left as it is
		if _, err := e.Apply(ctx, c, st); err != nil {
			t.Fatal(err)
		}
	}
	where := map[string]string{}
	ports, _ := f.Ports(ctx)
	for _, p := range ports {
		if p.In != nil {
			where[p.Name] = p.In.Label()
		}
	}
	// The labelled VLAN is in its Virtual Router; the one without a label
	// and the Ethernet interface that only carries them are unused.
	if where["enX3.2011"] != "VR-01" || where["enX3.2012"] != "VR-HOLD" || where["enX3"] != "VR-HOLD" {
		t.Fatalf("placement: %v", where)
	}
	if made, _ := f.MadeDevices(ctx); !strings.Contains(strings.Join(made, " "), "enX3.2011") || !strings.Contains(strings.Join(made, " "), "enX3.2012") {
		t.Fatalf("a VLAN of this machine was removed: %v", made)
	}
}

// The three states of a negotiation (D272): phase 1 with a phase 2 is up,
// phase 1 alone is p1, and anything less is down.
func TestTunnelStates(t *testing.T) {
	e, f, _, c, st := setup(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	state := func(listing string) (string, string) {
		f.IKEStatusText = listing
		for _, tn := range e.Tunnels(ctx, c) {
			if tn.Name == "site-b" {
				return tn.State, tn.Detail
			}
		}
		return "", ""
	}
	p1 := "site-b: #1, ESTABLISHED, IKEv2, aa_i* bb_r\n  local  'a' @ 192.0.2.1[500]\n  remote 'b' @ 192.0.2.3[500]\n  established 5s ago, rekeying in 100s\n"
	p2 := "  site-b: #2, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256\n    in  c1 (-|0x1),  10 bytes, 1 packets\n    out c2 (-|0x1),  20 bytes, 1 packets\n"
	if s, d := state(p1 + p2); s != StateUp || !strings.Contains(d, "INSTALLED") || !strings.Contains(d, "20 bytes") {
		t.Errorf("both phases: %q\n%s", s, d)
	}
	if s, d := state(p1); s != StateP1 || !strings.Contains(d, "ESTABLISHED") {
		t.Errorf("phase 1 alone: %q\n%s", s, d)
	}
	if s, _ := state("site-b: #1, CONNECTING, IKEv2, aa_i* 00_r\n"); s != StateDown {
		t.Errorf("phase 1 not complete: %q", s)
	}
	if s, d := state("no tunnels"); s != StateDown || d != "" {
		t.Errorf("nothing: %q %q", s, d)
	}
}
