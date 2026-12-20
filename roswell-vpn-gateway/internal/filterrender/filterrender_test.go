// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package filterrender

import (
	"net/netip"
	"strings"
	"testing"
)

func in() Input {
	return Input{
		Management: "enX0", Hold: "VR-HOLD", VPNPrefix: "VR-*", TunnelPrefix: "TUN-*", InsidePorts: []string{"enX2"},
		Outside: []Outside{
			{Device: "VR-OUT-0001", Ports: []string{"enX1.606", "enX1"}, Peers: []netip.Addr{netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("2001:db8::3"), netip.MustParseAddr("192.0.2.3")}},
			{Device: "VR-OUT-0002"},
		},
	}
}

func has(t *testing.T, text string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(text, w) {
			t.Errorf("the ruleset lacks: %s", w)
		}
	}
}

func TestRuleset(t *testing.T) {
	r := Render(in())
	has(t, r,
		// replaced as a whole
		"table inet roswell\ndelete table inet roswell\ntable inet roswell {",
		// the data plane is never tracked
		`iifname != "enX0" notrack`, `oifname != "enX0" notrack`,
		// default deny to the gateway itself
		"type filter hook input priority filter; policy drop;",
		// IKE and ESP from the configured peers only, matched on the instance's device
		`iifname "VR-OUT-0001" jump outside_1`,
		"ip saddr { 192.0.2.3 } udp dport { 500, 4500 } counter accept",
		"ip saddr { 192.0.2.3 } meta l4proto esp counter accept",
		"ip6 saddr { 2001:db8::3 } udp dport { 500, 4500 } counter accept",
		`iifname "VR-HOLD" counter drop`,
		// forwarding is open, except to and from management
		"type filter hook forward priority filter; policy accept;",
		`iifname "enX0" counter drop`, `oifname "enX0" counter drop`,
		`oifname "TUN-*" tcp flags syn / syn,rst tcp option maxseg size set rt mtu`,
	)
	// The hold rule comes before the rule for Virtual Routers, whose
	// pattern would match the hold instance too.
	if strings.Index(r, `iifname "VR-HOLD" counter drop`) > strings.Index(r, `iifname "VR-*" counter accept`) {
		t.Error("the hold instance is accepted before it is dropped")
	}
	// No ping on the outside: only the ICMP that keeps traffic working.
	out := r[strings.Index(r, "chain outside_1 {"):strings.Index(r, "chain outside_2 {")]
	if strings.Contains(out, "echo-request") || strings.Contains(out, "tcp dport") || strings.Contains(out, "ct state") {
		t.Errorf("the outside chain accepts too much or tracks connections:\n%s", out)
	}
	// An outside instance without peers accepts no IKE at all.
	out2 := r[strings.Index(r, "chain outside_2 {"):strings.Index(r, "chain forward {")]
	if strings.Contains(out2, "500") || !strings.Contains(out2, "counter drop") {
		t.Errorf("an instance without peers:\n%s", out2)
	}
	// Connection state is used for management and nowhere else.
	if strings.Count(r, "ct state") != 2 || !strings.Contains(r[strings.Index(r, "chain management {"):strings.Index(r, "chain outside_1 {")], "ct state established,related counter accept") {
		t.Error("connection state outside the management chain")
	}
	if Render(in()) != r {
		t.Error("rendering is not stable")
	}
}

func TestAdminNetworks(t *testing.T) {
	i := in()
	if r := Render(i); !strings.Contains(r, "    tcp dport { 22, 443 } counter accept") {
		t.Fatal("without an allow-list the admin ports are open to the management network")
	}
	i.AdminNetworks = []netip.Prefix{netip.MustParsePrefix("172.30.0.0/16"), netip.MustParsePrefix("fd00:7ac0::/32"), netip.MustParsePrefix("10.20.0.0/16")}
	r := Render(i)
	has(t, r, "ip saddr { 10.20.0.0/16, 172.30.0.0/16 } tcp dport { 22, 443 } counter accept", "ip6 saddr { fd00:7ac0::/32 } tcp dport { 22, 443 } counter accept")
	if strings.Contains(r, "    tcp dport { 22, 443 } counter accept") {
		t.Fatal("the admin ports stayed open to everyone beside the allow-list")
	}
}

func TestParseListing(t *testing.T) {
	listing := `table inet roswell {
	chain input {
		comment "Everything addressed to the gateway itself"
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		iifname "enX0" jump management
		counter packets 7 bytes 420 drop comment "Everything else: dropped"
	}

	chain management {
		comment "Management interface"
		ct state established,related counter packets 1234567 bytes 89012345 accept comment "Connections already open"
		ip saddr { 172.30.0.0/16 } tcp dport { 22, 443 } counter packets 3 bytes 180 accept comment "Web interface and SSH"
	}
}
`
	got := Parse(listing)
	if len(got) != 2 || got[0].Name != "input" || got[0].Title != "Everything addressed to the gateway itself" || got[1].Title != "Management interface" {
		t.Fatalf("chains: %+v", got)
	}
	if len(got[0].Rules) != 3 || got[0].Rules[0].Counted || got[0].Rules[0].Text != `iifname "lo" accept` {
		t.Errorf("input rules: %+v", got[0].Rules)
	}
	last := got[0].Rules[2]
	if !last.Counted || last.Packets != 7 || last.Bytes != 420 || last.Text != "drop" || last.What != "Everything else: dropped" {
		t.Errorf("counted rule: %+v", last)
	}
	m := got[1].Rules
	if m[0].Packets != 1234567 || m[0].Text != "ct state established,related accept" ||
		m[1].Text != "ip saddr { 172.30.0.0/16 } tcp dport { 22, 443 } accept" || m[1].What != "Web interface and SSH" {
		t.Errorf("management rules: %+v", m)
	}
	// What Render writes names every chain and describes every counted rule.
	for _, line := range strings.Split(Render(in()), "\n") {
		if strings.Contains(line, " counter ") && !strings.Contains(line, `comment "`) {
			t.Errorf("a counted rule without a description: %s", line)
		}
	}
	if n := strings.Count(Render(in()), "  chain "); n != strings.Count(Render(in()), `    comment "`) {
		t.Errorf("%d chains, but not as many titles", n)
	}
}

func TestNAT(t *testing.T) {
	i := in()
	// Without NAT rules there is no NAT chain and no connection state
	// beyond management.
	if r := Render(i); strings.Contains(r, "nat_") || strings.Contains(r, "ct zone") || strings.Contains(r, "snat") {
		t.Fatalf("NAT without a rule:\n%s", r)
	}
	pfx := netip.MustParsePrefix
	i.NAT = []NAT{
		{Name: "VR-01 ours", Device: "TUN-0001", Real: pfx("10.1.0.0/24"), SeenAs: pfx("172.16.1.0/24")},
		{Name: "VR-01 theirs", Peer: true, Device: "TUN-0001", Real: pfx("10.1.0.0/24"), SeenAs: pfx("172.16.2.0/24")},
		{Name: "VR-01 odd", Device: "TUN-0001", Real: pfx("10.8.0.0/20"), SeenAs: pfx("172.20.16.0/20")},
		{Name: "VR-01 one", Device: "TUN-0001", Real: pfx("10.9.0.7/32"), SeenAs: pfx("172.16.9.9/32")},
		{Name: "VR-01 six", Device: "TUN-0001", Real: pfx("fd00:1::/64"), SeenAs: pfx("2001:db8:1::/64")},
		{Name: "VR-02 hide", Port: true, Device: "TUN-0002", Real: pfx("10.50.0.0/16"), SeenAs: pfx("169.254.2.1/32"), Zone: 2, Inside: []string{"enX3", "enX2.20"}},
	}
	r := Render(i)
	has(t, r,
		// this site's addresses: source on the way out, destination on the way in
		`oifname "TUN-0001" ip saddr 10.1.0.0/24 counter ip saddr set ip saddr & 0.0.0.255 | 172.16.1.0`,
		`iifname "TUN-0001" ip daddr 172.16.1.0/24 counter ip daddr set ip daddr & 0.0.0.255 | 10.1.0.0`,
		// the peer's addresses: the other way round
		`iifname "TUN-0001" ip saddr 10.1.0.0/24 counter ip saddr set ip saddr & 0.0.0.255 | 172.16.2.0`,
		`oifname "TUN-0001" ip daddr 172.16.2.0/24 counter ip daddr set ip daddr & 0.0.0.255 | 10.1.0.0`,
		// a prefix length that is not on a byte boundary
		`ip saddr set ip saddr & 0.0.15.255 | 172.20.16.0`,
		// one address
		`oifname "TUN-0001" ip saddr 10.9.0.7 counter ip saddr set 172.16.9.9`,
		// IPv6
		`oifname "TUN-0001" ip6 saddr fd00:1::/64 counter ip6 saddr set ip6 saddr & ::ffff:ffff:ffff:ffff | 2001:db8:1::`,
		// before routing on the way in, after routing on the way out, and no connection state
		"type filter hook prerouting priority -290; policy accept;", "type filter hook postrouting priority 290; policy accept;",
		// the port rule: tracked in its Virtual Router's zone, both directions, and nothing else
		`iifname { "enX2.20", "enX3" } ip saddr 10.50.0.0/16 ct zone set 2 accept`,
		`iifname "TUN-0002" ip daddr 169.254.2.1 ct zone set 2 accept`,
		`oifname "TUN-0002" ip saddr 10.50.0.0/16 counter snat ip to 169.254.2.1`,
	)
	// The exceptions come before the rule that keeps everything else untracked.
	raw := r[strings.Index(r, "chain raw_in {"):strings.Index(r, "chain raw_out {")]
	if strings.Index(raw, "ct zone set 2") > strings.Index(raw, "notrack") {
		t.Error("the port rule's traffic is marked untracked before it is excepted")
	}
	// Static rules never touch connection state.
	stat := r[strings.Index(r, "chain nat_in {"):strings.Index(r, "chain nat_port {")]
	if strings.Contains(stat, "ct ") || strings.Contains(stat, "snat") || strings.Contains(stat, "dnat") {
		t.Errorf("a static rule uses connection state:\n%s", stat)
	}
}

// Link-local traffic keeps the port as its input interface (found in the
// lab, D144): without these rules IPv6 neighbour discovery was dropped and
// no IPv6 host could find the gateway.
func TestLinkLocalTrafficOnPortsInsideInstances(t *testing.T) {
	r := Render(in())
	has(t, r,
		`iifname { "enX1", "enX1.606" } jump outside_1`,
		`iifname { "enX2" } icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } counter accept`,
		`iifname "TUN-*" icmpv6 type {`,
	)
	// Nothing but ICMPv6 is accepted that way: no service listens there.
	for _, line := range strings.Split(r, "\n") {
		if strings.Contains(line, `iifname { "enX2" }`) && !strings.Contains(line, "icmpv6 type") {
			t.Errorf("an Inside port accepts more than neighbour discovery: %s", line)
		}
	}
	// An instance without ports of its own gets no empty set, which the kernel would refuse.
	if strings.Contains(r, "iifname {  }") {
		t.Error("an empty set of ports")
	}
}

func TestTheClusterPortIsClosedUnlessThereIsACluster(t *testing.T) {
	in := Input{Management: "enX0", Hold: "VR-HOLD", VPNPrefix: "VR-*", TunnelPrefix: "TUN-*"}
	if text := Render(in); strings.Contains(text, "12001") {
		t.Fatalf("a gateway by itself has the cluster port open:\n%s", text)
	}
	// In a cluster: from the other member's addresses only.
	in.ClusterFrom = []netip.Prefix{netip.MustParsePrefix("172.30.103.12/32"), netip.MustParsePrefix("fd00:7ac0::12/128")}
	text := Render(in)
	for _, want := range []string{
		`ip saddr { 172.30.103.12/32 } tcp dport 12001 counter accept comment "Cluster channel, from the other member of the cluster (IPv4)"`,
		`ip6 saddr { fd00:7ac0::12/128 } tcp dport 12001 counter accept comment "Cluster channel, from the other member of the cluster (IPv6)"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %s\n%s", want, text)
		}
	}
	// The rule is in the management chain, before its final drop, and nowhere else.
	mg := text[strings.Index(text, "chain management {"):]
	mg = mg[:strings.Index(mg, "  }")]
	if strings.Count(text, "12001") != 2 || strings.Count(mg, "12001") != 2 || strings.Index(mg, "12001") > strings.Index(mg, "Everything else: dropped") {
		t.Error("the cluster rule is not in the management chain before the drop")
	}
	// While a new member is awaited: from the management network, and it says so.
	in.ClusterFrom, in.ClusterJoin = []netip.Prefix{netip.MustParsePrefix("172.30.103.0/24")}, true
	if text := Render(in); !strings.Contains(text, `ip saddr { 172.30.103.0/24 } tcp dport 12001 counter accept comment "Cluster channel, from the management network, while the other member is awaited (IPv4)"`) {
		t.Errorf("%s", text)
	}
}

func TestSeveralManagementInterfaces(t *testing.T) {
	out := Render(Input{Management: "enX0", ManagementMore: []string{"enX8"}})
	for _, want := range []string{`iifname { "enX0", "enX8" } jump management`, `iifname != { "enX0", "enX8" } notrack`,
		`iifname { "enX0", "enX8" } counter drop comment "Nothing is forwarded from management"`} {
		if !strings.Contains(out, want) {
			t.Errorf("the ruleset lacks: %s\n%s", want, out)
		}
	}
}

func TestManagementServicesPerInterface(t *testing.T) {
	// Nothing named: the rules are as they were, for every interface.
	all := Render(Input{Management: "enX0", ManagementMore: []string{"enX8"}})
	if !strings.Contains(all, `tcp dport { 22, 443 } counter accept`) || !strings.Contains(all, `icmp type { echo-request, destination-unreachable`) {
		t.Fatalf("unrestricted:\n%s", all)
	}
	// The second interface answers the web interface only; no ping, no SSH.
	out := Render(Input{Management: "enX0", ManagementMore: []string{"enX8"}, ManagementServices: map[string][]string{"enX8": {"https"}},
		AdminNetworks: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}})
	for _, want := range []string{
		`ip saddr { 10.20.0.0/16 } tcp dport 443 counter accept comment "Web interface, from the admin networks (IPv4)"`,
		`iifname { "enX0" } ip saddr { 10.20.0.0/16 } tcp dport 22 counter accept comment "SSH, from the admin networks (IPv4)"`,
		`iifname { "enX0" } icmp type echo-request counter accept`,
		`icmp type { destination-unreachable, time-exceeded, parameter-problem } counter accept comment "Error messages, IPv4"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the ruleset lacks: %s\n%s", want, out)
		}
	}
	if strings.Contains(out, "tcp dport { 22, 443 }") {
		t.Errorf("the rule for every interface is still there:\n%s", out)
	}
	// A service no interface answers has no rule at all.
	none := Render(Input{Management: "enX0", ManagementServices: map[string][]string{"enX0": {"https"}}})
	if strings.Contains(none, "tcp dport 22 ") || strings.Contains(none, `comment "Ping, IPv4`) || strings.Contains(none, `icmp type { echo-request`) || !strings.Contains(none, `tcp dport 443 counter accept comment "Web interface, from any address"`) {
		t.Errorf("SSH and ping closed everywhere:\n%s", none)
	}
}

// SNMP (D244) is let in from the managers only, on the management
// interfaces that are open to it, and not at all without managers.
func TestSNMPIsOpenToTheManagersOnly(t *testing.T) {
	in := Input{Management: "enX0", ManagementMore: []string{"enX8"}, Hold: "VR-HOLD", VPNPrefix: "VR-*", TunnelPrefix: "TUN-*"}
	if text := Render(in); strings.Contains(text, "dport 161") {
		t.Fatalf("SNMP is open without a manager:\n%s", text)
	}
	in.SNMPFrom = []netip.Prefix{netip.MustParsePrefix("172.30.10.5/32"), netip.MustParsePrefix("2001:db8::/64")}
	text := Render(in)
	for _, want := range []string{`ip saddr { 172.30.10.5/32 } udp dport 161 counter accept comment "SNMP, from the managers (IPv4)"`, `ip6 saddr { 2001:db8::/64 } udp dport 161 counter accept comment "SNMP, from the managers (IPv6)"`} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %s in:\n%s", want, text)
		}
	}
	// An interface that is named without it is closed to it.
	in.ManagementServices = map[string][]string{"enX8": {"https"}}
	if text = Render(in); !strings.Contains(text, `ip saddr { 172.30.10.5/32 } udp dport 161`) || !strings.Contains(text, `iifname { "enX0" } ip saddr { 172.30.10.5/32 }`) && !strings.Contains(text, `iifname "enX0" ip saddr { 172.30.10.5/32 }`) {
		t.Errorf("SNMP is not kept to the interface that is open to it:\n%s", text)
	}
	in.ManagementServices = map[string][]string{"enX8": {"https"}, "enX0": {"https", "ssh", "ping"}}
	if text = Render(in); strings.Contains(text, "dport 161") {
		t.Errorf("SNMP is open though no interface is open to it:\n%s", text)
	}
}

// OSPFv3 from further away than the link never reaches the routing daemon
// (D286): the rule stands before the one that lets Inside and Tunnel
// interfaces reach it.
func TestOSPFv3OnlyOnTheLink(t *testing.T) {
	text := Render(Input{Management: "enX0", VPNPrefix: "VR-*", TunnelPrefix: "TUN-*", Hold: "VR-HOLD"})
	drop := strings.Index(text, `meta nfproto ipv6 meta l4proto 89 ip6 daddr != { fe80::/10, ff02::5, ff02::6 } counter drop`)
	accept := strings.Index(text, `iifname "VR-*" counter accept`)
	if drop < 0 || accept < 0 || drop > accept {
		t.Fatalf("the OSPFv3 rule is missing or comes too late:\n%s", text)
	}
}

// VRRP has no secret in version 3: only the other member's adverts, and
// only those sent on the link (hop limit 255), are let in (M11).
func TestVRRPOnlyFromTheOtherMemberOnTheLink(t *testing.T) {
	i := in()
	i.Outside[0].VRRPFrom = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
	i.Outside[1].VRRPFrom = []netip.Addr{netip.MustParseAddr("2001:db8::2")}
	r := Render(i)
	has(t, r,
		"ip saddr 192.0.2.2 ip protocol vrrp ip ttl 255 counter accept",
		"ip6 saddr 2001:db8::2 meta l4proto vrrp ip6 hoplimit 255 counter accept")
	if n := strings.Count(r, "vrrp"); n != 2 {
		t.Errorf("VRRP is let in %d times, not 2:\n%s", n, r)
	}
}
