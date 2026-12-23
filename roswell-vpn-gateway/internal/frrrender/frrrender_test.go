// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package frrrender

import (
	"fmt"
	"roswell-vpn-gateway/internal/bgpopt"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

const y = `
interfaces:
  - {label: OUT-0001, addresses: [192.0.2.1/24, "2001:db8::1/64"], gateways: [192.0.2.254, "2001:db8::fe"]}
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
virtual_routers:
  - name: VR-01
    static_routes:
      - {destination: 10.203.10.0/24, next_hop: interface, interface: TUN-0001}
      - {destination: "fd00:203:10::/64", next_hop: interface, interface: TUN-0001, metric: 50}
      - {destination: 10.50.0.0/16, next_hop: ip, gateway: 10.201.20.254, interface: IN-0001}
      - {destination: 10.66.0.0/16, next_hop: discard}
      - {destination: 10.99.0.0/16, next_hop: interface, interface: TUN-0002}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01}
  - {id: 2, virtual_router: VR-01}
`

func TestRender(t *testing.T) {
	c, err := config.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	dev := map[string]string{"OUT-0001": "enX1", "IN-0001": "enX2", "TUN-0001": "TUN-0001"} // TUN-0002 is unused
	inst := map[string]string{"OUT-0001": "VR-OUT-0001", "VR-01": "VR-01"}
	text, skipped := Render(c, Names{Instance: func(l string) string { return inst[l] }, Device: func(l string) string { return dev[l] }})
	want := `vrf VR-01
 ip route 10.203.10.0/24 TUN-0001 10
 ip route 10.50.0.0/16 10.201.20.254 enX2 10
 ip route 10.66.0.0/16 blackhole 10
 ipv6 route fd00:203:10::/64 TUN-0001 50
exit-vrf
!
vrf VR-OUT-0001
 ip route 0.0.0.0/0 192.0.2.254 enX1
 ipv6 route ::/0 2001:db8::fe enX1
exit-vrf
!
`
	if !strings.HasSuffix(text, want) {
		t.Fatalf("got:\n%s\nwant it to end with:\n%s", text, want)
	}
	if !strings.HasPrefix(text, Header+"\nfrr defaults traditional\n") {
		t.Fatalf("header:\n%s", text)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "10.99.0.0/16") || strings.Contains(text, "10.99.0.0") {
		t.Fatalf("a route through an unused Tunnel Interface must be kept back: %v", skipped)
	}
	// The same configuration always gives the same text.
	again, _ := Render(c, Names{Instance: func(l string) string { return inst[l] }, Device: func(l string) string { return dev[l] }})
	if again != text {
		t.Fatal("rendering is not stable")
	}
}

func TestNoRoutes(t *testing.T) {
	text, skipped := Render(config.New(), Names{Instance: func(string) string { return "" }, Device: func(string) string { return "" }})
	if strings.Contains(text, "vrf ") || len(skipped) != 0 {
		t.Fatalf("%s %v", text, skipped)
	}
}

const bgp = `
interfaces:
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      router_id: 10.255.0.1
      networks: [10.201.20.0/24, "fd00:201:20::/64"]
      redistribute: [static, connected]
      neighbors:
        - {address: 169.254.1.2, remote_as: 64512, bfd: true, password: s3cret, description: AWS tunnel 1, max_prefix: 100}
        - {address: "fd00:ffff:1::2", remote_as: 64512, address_families: [ipv4, ipv6]}
        - {address: 10.99.0.1, remote_as: 65001, multihop: 3, update_source: LO-0001, keepalive: 10, hold: 30, enabled: false}
        - {address: 10.99.0.2, remote_as: 65009, multihop: 2, update_source: TUN-0002}
  - name: VR-02
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30, "fd00:ffff:1::1/64"]}
  - {id: 2, virtual_router: VR-01}
loopbacks:
  - {id: 1, virtual_router: VR-01, addresses: [10.255.0.1/32]}
`

func TestBGP(t *testing.T) {
	c, err := config.Parse([]byte(bgp))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	dev := map[string]string{"IN-0001": "enX2", "TUN-0001": "TUN-0001", "LO-0001": "LO-0001"} // TUN-0002 is unused
	text, skipped := Render(c, Names{Instance: func(l string) string { return l }, Device: func(l string) string { return dev[l] }})
	want := `router bgp 65001 vrf VR-01
 bgp router-id 10.255.0.1
 no bgp default ipv4-unicast
 no bgp ebgp-requires-policy
 neighbor 169.254.1.2 remote-as 64512
 neighbor 169.254.1.2 description AWS tunnel 1
 neighbor 169.254.1.2 bfd
 neighbor 169.254.1.2 password s3cret
 neighbor fd00:ffff:1::2 remote-as 64512
 neighbor 10.99.0.1 remote-as 65001
 neighbor 10.99.0.1 shutdown
 neighbor 10.99.0.1 update-source LO-0001
 neighbor 10.99.0.1 timers 10 30
 address-family ipv4 unicast
  network 10.201.20.0/24
  redistribute connected
  redistribute static
  neighbor 169.254.1.2 activate
  neighbor 169.254.1.2 maximum-prefix 100
  neighbor fd00:ffff:1::2 activate
  neighbor 10.99.0.1 activate
 exit-address-family
 address-family ipv6 unicast
  network fd00:201:20::/64
  redistribute connected
  redistribute static
  neighbor fd00:ffff:1::2 activate
 exit-address-family
exit
!
`
	if !strings.HasSuffix(text, want) {
		t.Errorf("got:\n%s", text)
	}
	// A neighbor whose source interface is unused is said so, not rendered.
	if len(skipped) != 1 || !strings.Contains(skipped[0], "BGP neighbor 10.99.0.2 in VR-01 not applied: TUN-0002 is unused") || strings.Contains(text, "10.99.0.2") {
		t.Errorf("skipped: %v", skipped)
	}
	if u := Protocols(c); !u.BGP || !u.BFD {
		t.Errorf("protocols: %+v", u)
	}
	plain, _ := config.Parse([]byte(y))
	if u := Protocols(plain); u.BGP || u.BFD {
		t.Errorf("a configuration without BGP needs %+v", u)
	}
}

// The options of D208: timers, graceful restart, best path, and what a
// neighbor may have of its own.
func TestBGPOptions(t *testing.T) {
	c, err := config.Parse([]byte(bgp))
	if err != nil {
		t.Fatal(err)
	}
	var b *config.BGP
	for i := range c.VirtualRouters {
		if c.VirtualRouters[i].BGP != nil {
			b = c.VirtualRouters[i].BGP
			break
		}
	}
	b.Keepalive, b.Hold, b.GracefulRestart, b.RestartTime, b.StalePathTime = 10, 30, "full", 90, 300
	b.MaxPaths, b.LocalPreference, b.AlwaysCompareMED, b.DeterministicMED = 2, 150, true, true
	n := &b.Neighbors[0]
	n.ConnectRetry, n.AdvertisementInterval, n.Passive, n.GracefulRestart, n.LocalAS = 30, 5, true, "helper", 65099
	for k, v := range map[string]any{"allow_as_in": int64(1), "next_hop_self": "on", "remove_private_as": "on", "default_originate": true, "weight": int64(200)} {
		n.IPv4[k] = v
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	dev := map[string]string{"IN-0001": "enX2", "TUN-0001": "TUN-0001", "LO-0001": "LO-0001"}
	text, _ := Render(c, Names{Instance: func(l string) string { return l }, Device: func(l string) string { return dev[l] }})
	a := n.Address
	for _, want := range []string{" timers bgp 10 30\n", " bgp graceful-restart\n", " bgp graceful-restart restart-time 90\n", " bgp graceful-restart stalepath-time 300\n",
		" bgp default local-preference 150\n", " bgp always-compare-med\n", " bgp deterministic-med\n", " bgp bestpath as-path multipath-relax\n", "  maximum-paths 2\n",
		" neighbor " + a + " timers connect 30\n", " neighbor " + a + " advertisement-interval 5\n", " neighbor " + a + " passive\n", " neighbor " + a + " graceful-restart-helper\n",
		" neighbor " + a + " local-as 65099", "  neighbor " + a + " allowas-in 1\n", "  neighbor " + a + " next-hop-self\n", "  neighbor " + a + " remove-private-AS\n",
		"  neighbor " + a + " default-originate\n", "  neighbor " + a + " weight 200\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	// Switched off (D210), BGP is not in the text and bgpd is not asked for.
	no := false
	b.Enabled = &no
	if text, _ := Render(c, Names{Instance: func(l string) string { return l }, Device: func(l string) string { return dev[l] }}); strings.Contains(text, "router bgp") || Protocols(c).BGP {
		t.Errorf("BGP that is switched off is still rendered:\n%s", text)
	}
	b.Enabled = nil
	// Out of range, or half a pair of timers, is refused.
	b.Hold = 0
	if ps := c.Validate(); len(ps) < 1 {
		t.Errorf("a keepalive without a hold time passed: %v", ps)
	}
	if _, bad := bgpopt.Clean(bgpopt.ScopePeerAF, map[string]any{"allow_as_in": 11}); len(bad) != 1 {
		t.Errorf("allow-as-in 11 passed: %v", bad)
	}
}

// A BGP peer profile is a peer group in each instance that uses it, and
// only there; BFD profiles are written while something uses BFD (D214).
func TestPeerProfilesAndBFDProfiles(t *testing.T) {
	const yml = `
interfaces:
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
  - {label: IN-0002, virtual_router: VR-02, addresses: [10.202.20.1/24]}
bfd_profiles:
  - {name: FAST, options: {detect_multiplier: 3, receive_interval: 200, transmit_interval: 200}}
bgp_peer_profiles:
  - {name: SITE-B, remote_as: 65003, bfd: true, keepalive: 10, hold: 30, options: {bfd_profile: FAST}, ipv4: {activate: true, max_prefix: 1000}}
  - {name: UNUSED, remote_as: 65009}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      neighbors:
        - {address: 10.201.20.9, remote_as: 65003, peer_profile: SITE-B, description: first}
        - {address: 10.201.20.10, peer_profile: SITE-B, ipv4: {weight: 50}}
  - name: VR-02
    bgp:
      asn: 65002
      neighbors:
        - {address: 10.202.20.9, remote_as: 65009}
`
	c, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	dev := map[string]string{"IN-0001": "enX2", "IN-0002": "enX3"}
	text, _ := Render(c, Names{Instance: func(l string) string { return l }, Device: func(l string) string { return dev[l] }})
	for _, want := range []string{
		"bfd\n profile FAST\n  detect-multiplier 3\n  receive-interval 200\n  transmit-interval 200\n exit\n !\nexit\n",
		" neighbor SITE-B peer-group\n neighbor SITE-B remote-as 65003\n neighbor SITE-B bfd\n neighbor SITE-B timers 10 30\n neighbor SITE-B bfd profile FAST\n" +
			// the member does not repeat the AS of its profile
			" neighbor 10.201.20.9 peer-group SITE-B\n neighbor 10.201.20.9 description first\n neighbor 10.201.20.10 peer-group SITE-B\n",
		"  neighbor SITE-B activate\n  neighbor SITE-B maximum-prefix 1000\n  neighbor 10.201.20.10 weight 50\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks:\n%s\n--- in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "UNUSED") || strings.Count(text, "neighbor SITE-B peer-group\n") != 1 || strings.Contains(text, "neighbor 10.201.20.9 remote-as") {
		t.Errorf("a profile is written where it is not used, or twice, or a member repeats the AS:\n%s", text)
	}
	// A built-in BFD profile is written when something names it, and only then.
	bi, err := config.Parse([]byte(strings.Replace(yml, "bfd_profile: FAST", "bfd_profile: Check-Point", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if text, _ := Render(bi, Names{Instance: func(l string) string { return l }, Device: func(l string) string { return dev[l] }}); !strings.Contains(text,
		" profile Check-Point\n  detect-multiplier 10\n  receive-interval 300\n  transmit-interval 300\n exit\n") || strings.Contains(text, "profile Palo-Alto") {
		t.Errorf("the built-in profile in use is not written, or one not in use is:\n%s", text)
	}
	// Another AS on the neighbor than its profile has is refused.
	bad, _ := config.Parse([]byte(strings.Replace(yml, "remote_as: 65003, peer_profile: SITE-B", "remote_as: 65004, peer_profile: SITE-B", 1)))
	if ps := bad.Validate(); len(ps) != 1 || !strings.Contains(ps[0].String(), "gives the Remote AS") {
		t.Errorf("a neighbor with another AS than its profile: %v", ps)
	}
}

func TestOSPF(t *testing.T) {
	c, err := config.Parse([]byte(`
interfaces:
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
virtual_routers:
  - name: VR-01
    bgp: {asn: 65001, redistribute: [ospf], neighbors: [{address: "fd00:ffff:1::2", remote_as: 65003, multihop: 2}]}
    ospf:
      router_id: 10.255.0.1
      redistribute: [static, bgp]
      interfaces:
        - {interface: TUN-0001, area: "0", address_families: [ipv4, ipv6], bfd: true, key: s3cret}
        - {interface: IN-0001, area: 0.0.0.10, passive: true, cost: 50, hello: 5, dead: 20, key: older, key_id: 7, algorithm: md5}
        - {interface: LO-0001, area: "0"}
        - {interface: TUN-0002, area: "0", address_families: [ipv6]}
  - name: VR-02
    ospf:
      interfaces: [{interface: TUN-0003, area: "5", address_families: [ipv6]}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01}
  - {id: 3, virtual_router: VR-02}
loopbacks:
  - {id: 1, virtual_router: VR-01, addresses: [10.255.0.1/32]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	dev := map[string]string{"IN-0001": "enX2", "TUN-0001": "TUN-0001", "TUN-0003": "TUN-0003", "LO-0001": "LO-0001"} // TUN-0002 is unused
	text, skipped := Render(c, Names{Instance: func(l string) string { return l }, Device: func(l string) string { return dev[l] }})
	for _, want := range []string{
		"key chain ospf-TUN-0001\n key 1\n  key-string s3cret\n  cryptographic-algorithm hmac-sha-256\n exit\nexit\n",
		"key chain ospf-enX2\n key 7\n  key-string older\n  cryptographic-algorithm md5\n",
		// a tunnel: point-to-point, no packet-size check, both protocols
		"interface TUN-0001\n ip ospf area 0.0.0.0\n ip ospf network point-to-point\n ip ospf mtu-ignore\n ip ospf bfd\n ip ospf authentication key-chain ospf-TUN-0001\n" +
			" ipv6 ospf6 area 0.0.0.0\n ipv6 ospf6 network point-to-point\n ipv6 ospf6 mtu-ignore\n ipv6 ospf6 bfd\n ipv6 ospf6 authentication keychain ospf-TUN-0001\nexit\n",
		"interface enX2\n ip ospf area 0.0.0.10\n ip ospf cost 50\n ip ospf passive\n ip ospf hello-interval 5\n ip ospf dead-interval 20\n ip ospf authentication key-chain ospf-enX2\nexit\n",
		"interface LO-0001\n ip ospf area 0.0.0.0\nexit\n",
		"router ospf vrf VR-01\n ospf router-id 10.255.0.1\n redistribute bgp\n redistribute static\nexit\n",
		"router ospf6 vrf VR-01\n ospf6 router-id 10.255.0.1\n redistribute bgp\n redistribute static\nexit\n",
		// only OSPFv3 in the second Virtual Router
		"interface TUN-0003\n ipv6 ospf6 area 0.0.0.5\n", "router ospf6 vrf VR-02\nexit\n",
		// BGP announces OSPF's routes under each family's own name for them
		"  redistribute ospf\n", "  redistribute ospf6\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks:\n%s\n--- in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "router ospf vrf VR-02") {
		t.Error("OSPFv2 started in a Virtual Router that uses only OSPFv3")
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "OSPF on TUN-0002 in VR-01 not applied") {
		t.Errorf("skipped: %v", skipped)
	}
	// Key chains and interfaces come before the routers that use them.
	if strings.Index(text, "key chain") > strings.Index(text, "interface TUN-0001") || strings.Index(text, "interface TUN-0001") > strings.Index(text, "router ospf") {
		t.Error("order of the sections")
	}
	if u := Protocols(c); !u.OSPF || !u.OSPF6 || !u.BFD || !u.BGP {
		t.Errorf("protocols: %+v", u)
	}
}

func TestPrefixListsAndRouteMaps(t *testing.T) {
	c, err := config.Parse([]byte(`
schema_version: 1
prefix_lists:
  - name: BRANCH
    entries:
      - {prefix: 10.2.0.0/16, ge: 24, le: 28}
      - {prefix: "2001:db8::/32", le: 64}
      - {action: deny, prefix: 10.3.3.0/24}
  - name: V4ONLY
    entries: [{prefix: 0.0.0.0/0}]
route_maps:
  - name: FROM-PEER
    rules:
      - {match_prefix_list: BRANCH, set_local_preference: 200}
      - {action: deny, match_prefix_list: V4ONLY}
      - {}
  - name: TO-PEER
    rules:
      - {set_metric: 0, set_as_path_prepend: [65001, 65001]}
  - name: V4
    rules:
      - {match_prefix_list: V4ONLY}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      redistribute: [connected, static, ospf]
      redistribute_route_maps: {static: TO-PEER, ospf: TO-PEER}
      neighbors:
        - {address: 169.254.1.2, remote_as: 64512, address_families: [ipv4, ipv6], route_map_in: FROM-PEER, route_map_out: TO-PEER}
    ospf:
      redistribute: [bgp, connected]
      redistribute_route_maps: {bgp: FROM-PEER}
      interfaces: [{interface: TUN-0001, area: "0", address_families: [ipv4, ipv6]}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	text, _ := Render(c, Names{Instance: func(l string) string { return l }, Device: func(l string) string { return l }})
	for _, want := range []string{
		// one list per family under the one name, each numbered by itself
		"ip prefix-list BRANCH seq 5 permit 10.2.0.0/16 ge 24 le 28\nip prefix-list BRANCH seq 10 deny 10.3.3.0/24\nipv6 prefix-list BRANCH seq 5 permit 2001:db8::/32 le 64\n",
		"ip prefix-list V4ONLY seq 5 permit 0.0.0.0/0\n",
		// one route map per family: a rule on a list of both families is
		// in both, a rule on an IPv4 list only in the IPv4 one
		"route-map FROM-PEER.v4 permit 10\n match ip address prefix-list BRANCH\n set local-preference 200\nexit\n!\nroute-map FROM-PEER.v4 deny 20\n match ip address prefix-list V4ONLY\nexit\n!\nroute-map FROM-PEER.v4 permit 30\nexit\n",
		"route-map FROM-PEER.v6 permit 10\n match ipv6 address prefix-list BRANCH\n set local-preference 200\nexit\n!\nroute-map FROM-PEER.v6 permit 30\nexit\n",
		"route-map TO-PEER.v4 permit 10\n set metric 0\n set as-path prepend 65001 65001\nexit\n",
		"route-map TO-PEER.v6 permit 10\n set metric 0\n set as-path prepend 65001 65001\nexit\n",
		// a route map with nothing for IPv6 refuses every IPv6 route
		"route-map V4.v4 permit 10\n match ip address prefix-list V4ONLY\nexit\n", "route-map V4.v6 deny 10\nexit\n",
		" address-family ipv4 unicast\n  redistribute connected\n  redistribute ospf route-map TO-PEER.v4\n  redistribute static route-map TO-PEER.v4\n" +
			"  neighbor 169.254.1.2 activate\n  neighbor 169.254.1.2 route-map FROM-PEER.v4 in\n  neighbor 169.254.1.2 route-map TO-PEER.v4 out\n  neighbor 169.254.1.2 soft-reconfiguration inbound\n",
		" address-family ipv6 unicast\n  redistribute connected\n  redistribute ospf6 route-map TO-PEER.v6\n  redistribute static route-map TO-PEER.v6\n" +
			"  neighbor 169.254.1.2 activate\n  neighbor 169.254.1.2 route-map FROM-PEER.v6 in\n  neighbor 169.254.1.2 route-map TO-PEER.v6 out\n  neighbor 169.254.1.2 soft-reconfiguration inbound\n",
		"router ospf vrf VR-01\n redistribute bgp route-map FROM-PEER.v4\n redistribute connected\nexit\n",
		"router ospf6 vrf VR-01\n redistribute bgp route-map FROM-PEER.v6\n redistribute connected\nexit\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks:\n%s\n--- in:\n%s", want, text)
		}
	}
	// No entry may match on the other family: a program of the routing
	// daemon that does not know the match would accept every route.
	for _, block := range strings.Split(text, "!\n") {
		if (strings.Contains(block, ".v4 ") && strings.Contains(block, "match ipv6")) || (strings.Contains(block, ".v6 ") && strings.Contains(block, "match ip address")) {
			t.Errorf("a match of the other family:\n%s", block)
		}
	}
	// What a neighbor sent is kept only where a route map could refuse some
	// of it: the neighbor of the first test has none, and gets no such line.
	if strings.Count(text, "soft-reconfiguration inbound") != 2 {
		t.Error("soft reconfiguration is set once per family of a neighbor with an inbound route map")
	}
	// The policy comes before the routers that name it.
	if strings.Index(text, "route-map FROM-PEER.v4 permit 10") > strings.Index(text, "router bgp") {
		t.Error("order of the sections")
	}
}

func TestOSPFAreas(t *testing.T) {
	c, err := config.Parse([]byte(`
schema_version: 1
interfaces:
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.1.0.1/24]}
  - {label: IN-0002, virtual_router: VR-02, addresses: [10.2.0.1/24]}
virtual_routers:
  - name: VR-01
    ospf:
      interfaces:
        - {interface: IN-0001, area: "0", address_families: [ipv4, ipv6]}
        - {interface: TUN-0001, area: "1", address_families: [ipv4, ipv6]}
        - {interface: TUN-0002, area: "2"}
      areas:
        - {area: "1", type: stub, no_summary: true}
        - {area: 2, type: nssa}
        - {area: 0.0.0.0, ranges: [10.1.0.0/16, "fd00:1::/32"]}
  - name: VR-02
    ospf:
      interfaces: [{interface: IN-0002, area: "5"}]
      areas: [{area: "5", type: stub, ranges: ["fd00:5::/32"]}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01, addresses: [169.254.2.1/30]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	text, _ := Render(c, Names{Instance: func(l string) string { return l }, Device: func(l string) string { return l }})
	for _, want := range []string{
		// each protocol gets the kind of each area, and the ranges of its own family
		"router ospf vrf VR-01\n area 0.0.0.1 stub no-summary\n area 0.0.0.2 nssa\n area 0.0.0.0 range 10.1.0.0/16\nexit\n",
		"router ospf6 vrf VR-01\n area 0.0.0.1 stub no-summary\n area 0.0.0.2 nssa\n area 0.0.0.0 range fd00:1::/32\nexit\n",
		// a Virtual Router that speaks only OSPFv2 gets no IPv6 range
		"router ospf vrf VR-02\n area 0.0.0.5 stub\nexit\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks:\n%s\n--- in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "router ospf6 vrf VR-02") {
		t.Error("OSPFv3 started for an area setting alone")
	}
}

func TestRouteMapRulesAboutCommunitiesAndASPaths(t *testing.T) {
	const y = `
schema_version: 1
prefix_lists:
  - {name: V4, entries: [{prefix: 10.0.0.0/8, le: 24}]}
route_maps:
  - name: BY-MARK
    rules:
      - {match_community: "65001:100", match_origin_as: 64512, set_communities: ["65001:200", no-export]}
      - {action: deny, match_prefix_list: V4, match_through_as: 65009}
      - {set_communities: ["65001:1"], replace_communities: true}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      neighbors: [{address: 169.254.1.2, remote_as: 64512, route_map_in: BY-MARK}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`
	c, err := config.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	names := Names{Instance: func(l string) string { return l }, Device: func(l string) string { return l }}
	text, _ := Render(c, names)
	for _, want := range []string{
		// one list per rule, named after the route map and the rule
		"bgp community-list standard BY-MARK.r1 permit 65001:100\n",
		"bgp as-path access-list BY-MARK.r1-o permit _64512$\n",
		"bgp as-path access-list BY-MARK.r2-t permit _65009_\n",
		"route-map BY-MARK.v4 permit 10\n match community BY-MARK.r1\n match as-path BY-MARK.r1-o\n set community 65001:200 no-export additive\nexit\n",
		"route-map BY-MARK.v4 deny 20\n match ip address prefix-list V4\n match as-path BY-MARK.r2-t\nexit\n",
		"route-map BY-MARK.v4 permit 30\n set community 65001:1\nexit\n",
		// the IPv6 map has no rule 2: its prefix list holds no IPv6 network
		"route-map BY-MARK.v6 permit 10\n match community BY-MARK.r1\n match as-path BY-MARK.r1-o\n set community 65001:200 no-export additive\nexit\n!\nroute-map BY-MARK.v6 permit 30\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks:\n%s\n--- in:\n%s", want, text)
		}
	}
	// The lists come before the route maps that name them.
	if strings.Index(text, "bgp community-list") > strings.Index(text, "route-map BY-MARK.v4") {
		t.Error("order of the sections")
	}
	// Without BGP nothing of such a route map is written: its lists would
	// be commands no running program knows.
	c.VirtualRouters[0].BGP = nil
	if text, _ := Render(c, names); strings.Contains(text, "community") || strings.Contains(text, "as-path") || strings.Contains(text, "route-map BY-MARK") {
		t.Errorf("written without BGP:\n%s", text)
	}
}

// AS path lists, community lists and the further settings of a rule (D227).
func TestASPathAndCommunityListsInRouteMaps(t *testing.T) {
	const y = `
schema_version: 1
as_path_lists:
  - {name: FROM-PROVIDER, entries: [{action: deny, value: _65010_}, {value: "^64512(_[0-9]+)*$"}]}
community_lists:
  - {name: GOLD, entries: [{value: "65001:100  65001:200"}]}
  - {name: BIG, kind: large, regex: true, entries: [{value: "^65001:5:.*"}]}
  - {name: TARGETS, kind: extended, entries: [{value: "rt 65001:100"}]}
route_maps:
  - name: OTHER
    rules: [{}]
  - name: IN
    rules:
      - match_local_preference: 0
        options: {as_path_list: FROM-PROVIDER, community_list: GOLD, community_exact: true, large_community_list: BIG, extcommunity_list: TARGETS, match_metric: 5,
                  set_weight: 200, set_large_communities: "65001:5:1 65001:5:2", set_large_communities_additive: true, set_comm_list_delete: GOLD,
                  set_next_hop_ipv4: 10.0.0.9, set_next_hop_ipv6: "2001:db8::9", on_match: goto, on_match_rule: 2, call: OTHER, description: from the provider}
      - {}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      neighbors: [{address: 169.254.1.2, remote_as: 64512, route_map_in: IN}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`
	c, err := config.Parse([]byte(strings.Replace(y, "      - match_local_preference: 0\n        options", "      - options", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	names := Names{Instance: func(l string) string { return l }, Device: func(l string) string { return l }}
	text, _ := Render(c, names)
	for _, want := range []string{
		"bgp as-path access-list FROM-PROVIDER seq 5 deny _65010_\nbgp as-path access-list FROM-PROVIDER seq 10 permit ^64512(_[0-9]+)*$\n",
		"bgp community-list standard GOLD seq 5 permit 65001:100 65001:200\n",
		"bgp large-community-list expanded BIG seq 5 permit ^65001:5:.*\n",
		"bgp extcommunity-list standard TARGETS seq 5 permit rt 65001:100\n",
		"route-map IN.v4 permit 10\n match as-path FROM-PROVIDER\n match community GOLD exact-match\n match large-community BIG\n match extcommunity TARGETS\n match metric 5\n set weight 200\n" +
			" set comm-list GOLD delete\n set large-community 65001:5:1 65001:5:2 additive\n set ip next-hop 10.0.0.9\n on-match goto 20\n call OTHER.v4\n description from the provider\nexit\n",
		" set ipv6 next-hop global 2001:db8::9\n on-match goto 20\n call OTHER.v6\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks:\n%s\n--- in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "route-map IN.v6 permit 10\n match as-path FROM-PROVIDER\n match community GOLD exact-match\n match large-community BIG\n match extcommunity TARGETS\n match metric 5\n set weight 200\n set comm-list GOLD delete\n set large-community 65001:5:1 65001:5:2 additive\n set ip next-hop") {
		t.Error("the IPv6 route map sets an IPv4 next hop")
	}
	// What is wrong is said in words.
	for bad, want := range map[string]string{
		"{as_path_list: NONE}":               `there is no AS path list "NONE"`,
		"{community_list: BIG}":              "community list BIG is of the type large, but the type standard is necessary here",
		"{call: IN}":                         "a route map cannot call itself",
		"{on_match: goto, on_match_rule: 9}": "Continue: Go to Rule must name a later rule",
	} {
		c, err := config.Parse([]byte(strings.Replace(y, "      - match_local_preference: 0\n        options: {as_path_list: FROM-PROVIDER, community_list: GOLD, community_exact: true, large_community_list: BIG, extcommunity_list: TARGETS, match_metric: 5,\n                  set_weight: 200, set_large_communities: \"65001:5:1 65001:5:2\", set_large_communities_additive: true, set_comm_list_delete: GOLD,\n                  set_next_hop_ipv4: 10.0.0.9, set_next_hop_ipv6: \"2001:db8::9\", on_match: goto, on_match_rule: 2, call: OTHER, description: from the provider}", "      - options: "+bad, 1)))
		if err != nil {
			t.Fatalf("%s: %v", bad, err)
		}
		if got := fmt.Sprint(c.Validate()); !strings.Contains(got, want) {
			t.Errorf("%s: %s", bad, got)
		}
	}
	for bad, want := range map[string]string{
		"as_path_lists:\n  - {name: X, entries: [{value: \"^1_ ; rm\"}]}":                  "is not a regular expression that the gateway accepts",
		"community_lists:\n  - {name: X, entries: [{value: \"65001:100:1\"}]}":             "is not a community",
		"community_lists:\n  - {name: X, kind: extended, entries: [{value: \"65001:1\"}]}": "write an extended community as rt 65001:100",
		"as_path_lists:\n  - {name: X, entries: []}":                                       "has no entry",
	} {
		c, err := config.Parse([]byte("schema_version: 1\n" + bad + "\n"))
		if err != nil {
			t.Fatalf("%s: %v", bad, err)
		}
		if got := fmt.Sprint(c.Validate()); !strings.Contains(got, want) {
			t.Errorf("%s: %s", bad, got)
		}
	}
}
