// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package filterrender writes the gateway's packet filter (SPEC §7): one
// ruleset, replaced as a whole at every commit.
//
// The filter protects the gateway itself, in two places: its Outside
// interfaces and its management interface. Traffic passing through the
// gateway is forwarded without connection state; nothing here inspects it.
//
// It is a pure function (SPEC §2.1 rule 3). The text is for nftables; the
// names of devices are given by the caller.
package filterrender

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Table is the one table the product owns. Rules of anything else on the
// machine are in other tables and are not touched.
const Table = "roswell"

// Outside is one outside routing instance.
type Outside struct {
	Label  string // OUT-nn, for the title shown to the admin
	Device string // the instance's device, which is what the input hook sees (D85)
	// Ports are the instance's own interfaces. Link-local and multicast
	// traffic, IPv6 neighbour discovery above all, reaches the input hook
	// with the port as its input interface, not the instance's device.
	Ports []string
	Peers []netip.Addr // addresses of the configured VPN peers
	// VRRPFrom is the other member of the cluster, where the two speak
	// VRRP for the cluster addresses (D248).
	VRRPFrom []netip.Addr
}

// Input is everything the filter is made from.
type Input struct {
	Management string // the management interface's device
	// ManagementMore are the devices of further management interfaces (D177).
	ManagementMore []string
	// ManagementServices says, for a management device that is named,
	// which of the services "https", "ssh" and "ping" answer on it
	// (D178). A device that is not named answers all.
	ManagementServices map[string][]string
	// AdminNetworks may reach the web interface and SSH. Empty: any
	// address that can reach the management interface.
	AdminNetworks []netip.Prefix
	Outside       []Outside
	// InsidePorts are the devices of the Inside interfaces: see Outside.Ports.
	InsidePorts []string
	Hold        string // the hold instance's device
	// VPNPrefix matches the devices of VPN Virtual Routers, with a
	// trailing "*".
	VPNPrefix string
	// TunnelPrefix matches tunnel devices, with a trailing "*".
	TunnelPrefix string
	// NAT rules of the Virtual Routers (SPEC §7, D45).
	NAT []NAT
	// ClusterFrom may reach the cluster channel's port on the management
	// interface: the other member's addresses, or, while a new member is
	// awaited, the management subnets. Empty: the port is closed (SPEC §8.3).
	ClusterFrom []netip.Prefix
	// ClusterJoin is true while ClusterFrom is the management subnets.
	ClusterJoin bool
	// SNMPFrom are the monitoring systems that may ask the SNMP daemon, on
	// the management interfaces open to the service "snmp" (D244).
	// Empty: the port is closed.
	SNMPFrom []netip.Prefix
}

// ClusterPort is the cluster channel's TCP port (D30).
const ClusterPort = 12001

// NAT is one NAT rule, with device names in place of labels.
type NAT struct {
	Name   string // Virtual Router and rule name, for the description
	Port   bool   // a port rule (connection state); otherwise static
	Peer   bool   // static: the peer's addresses are translated, not this site's
	Device string // the interface across which the translated addresses are seen
	Real   netip.Prefix
	SeenAs netip.Prefix // static: a network of the same size; port: one address
	// For a port rule: the connection-tracking zone of its Virtual Router,
	// and that Virtual Router's other devices, where the traffic arrives.
	Zone   int
	Inside []string
}

// rewrite returns the statement that maps an address of one network onto
// the same host in another network of the same size: per packet, without
// connection state. The checksums are corrected by the kernel.
func rewrite(field string, to netip.Prefix) string {
	fam := "ip"
	if !to.Addr().Is4() {
		fam = "ip6"
	}
	if to.IsSingleIP() {
		return fmt.Sprintf("%s %s set %s", fam, field, to.Addr())
	}
	// The host part is kept, the network part replaced.
	b := to.Addr().AsSlice()
	for i := range b {
		done := i * 8
		switch {
		case done >= to.Bits():
			b[i] = 0xff
		case done+8 <= to.Bits():
			b[i] = 0
		default:
			b[i] = 0xff >> (to.Bits() - done)
		}
	}
	hostMask, _ := netip.AddrFromSlice(b)
	return fmt.Sprintf("%s %s set %s %s & %s | %s", fam, field, fam, field, hostMask, to.Masked().Addr())
}

func match(field string, p netip.Prefix) string {
	fam := "ip"
	if !p.Addr().Is4() {
		fam = "ip6"
	}
	if p.IsSingleIP() {
		return fmt.Sprintf("%s %s %s", fam, field, p.Addr())
	}
	return fmt.Sprintf("%s %s %s", fam, field, p)
}

// quoted writes device names as a sorted set.
func quoted(devs []string) string {
	var q []string
	for _, d := range devs {
		q = append(q, fmt.Sprintf("%q", d))
	}
	sort.Strings(q)
	return set(q)
}

func set(addrs []string) string { return "{ " + strings.Join(addrs, ", ") + " }" }

// split sorts addresses into IPv4 and IPv6, as text, without duplicates.
func split[T interface{ String() string }](list []T, is4 func(T) bool) (v4, v6 []string) {
	seen := map[string]bool{}
	for _, a := range list {
		s := a.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		if is4(a) {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return
}

// Render returns the ruleset.
func Render(in Input) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	// One device is written as before; several as a set.
	mg := fmt.Sprintf("%q", in.Management)
	if len(in.ManagementMore) > 0 {
		mg = quoted(append([]string{in.Management}, in.ManagementMore...))
	}

	w("# Written by the Roswell VPN Gateway. Do not edit: it is replaced at every commit.")
	// Declared, then deleted, then written: the whole table is replaced in
	// one step whether or not it existed.
	w("table inet %s", Table)
	w("delete table inet %s", Table)
	w("table inet %s {", Table)

	// Stateless forwarding (SPEC §7): nothing on the data plane is ever
	// entered into, or looked up in, a connection table. Only the gateway's
	// own management connections are tracked.
	w("  chain raw_in {")
	w("    comment \"No connection state for traffic that is not management (arriving)\"")
	w("    type filter hook prerouting priority raw; policy accept;")
	// The one exception (D45): traffic under a port-translation rule is
	// tracked, in a zone of its Virtual Router, in both directions.
	for _, n := range in.NAT {
		if !n.Port {
			continue
		}
		var devs []string
		for _, d := range n.Inside {
			devs = append(devs, fmt.Sprintf("%q", d))
		}
		sort.Strings(devs)
		if len(devs) > 0 {
			w("    iifname %s %s ct zone set %d accept comment %q", set(devs), match("saddr", n.Real), n.Zone, n.Name+": tracked, to be hidden behind "+n.SeenAs.Addr().String())
		}
		w("    iifname %q %s ct zone set %d accept comment %q", n.Device, match("daddr", n.SeenAs), n.Zone, n.Name+": tracked, the replies")
	}
	w("    iifname != %s notrack", mg)
	w("  }")
	w("  chain raw_out {")
	w("    comment \"No connection state for traffic that is not management (leaving)\"")
	w("    type filter hook output priority raw; policy accept;")
	w("    oifname != %s notrack", mg)
	w("  }")

	w("  chain input {")
	w("    comment \"Everything addressed to the gateway itself\"")
	w("    type filter hook input priority filter; policy drop;")
	w("    iifname \"lo\" accept")
	w("    iifname %s jump management", mg)
	for i, o := range in.Outside {
		w("    iifname %q jump outside_%d", o.Device, i+1)
		if len(o.Ports) > 0 {
			w("    iifname %s jump outside_%d", quoted(o.Ports), i+1)
		}
	}
	// Ports without a role: everything is dropped (INSTALL §3.3).
	w("    iifname %q counter drop comment \"Ports without a role: dropped\"", in.Hold)
	// Inside and Tunnel interfaces reach only what listens in their own
	// Virtual Router; management services are not reachable from any
	// routing instance (D85). Not a filtering point (SPEC §7).
	// OSPFv3 is spoken between neighbors on one link: to a link-local
	// address or to its two multicast groups. The routing daemon does not
	// check that itself (CVE-2026-119776), so a host further away could
	// try to become a neighbor: such a packet is dropped here (D286).
	w("    meta nfproto ipv6 meta l4proto 89 ip6 daddr != { fe80::/10, ff02::5, ff02::6 } counter drop comment \"OSPFv3 to an address that is not on the link: dropped\"")
	w("    iifname %q counter accept comment \"From Inside and Tunnel interfaces, to routing daemons only\"", in.VPNPrefix)
	// Link-local traffic on those interfaces arrives with the interface
	// itself as input: what IPv6 needs to find its neighbours, and nothing
	// else, since no service of the gateway listens there.
	local := "icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }"
	if len(in.InsidePorts) > 0 {
		w("    iifname %s %s counter accept comment \"IPv6 neighbour discovery on Inside interfaces\"", quoted(in.InsidePorts), local)
	}
	w("    iifname %q %s counter accept comment \"IPv6 neighbour discovery on Tunnel Interfaces\"", in.TunnelPrefix, local)
	w("    counter drop comment \"Everything else: dropped\"")
	w("  }")

	// The management interface: replies to what the gateway started, the
	// web interface and SSH from the admin networks, and what an interface
	// needs to keep its addresses.
	w("  chain management {")
	w("    comment \"Management interface\"")
	w("    ct state established,related counter accept comment \"Connections already open, and replies to what the gateway asked\"")
	w("    ct state invalid counter drop comment \"Packets that belong to no connection: dropped\"")
	// on returns how a rule is limited to the management devices that
	// answer a service: not at all when every one does, and ok false when
	// none does.
	devices := append([]string{in.Management}, in.ManagementMore...)
	on := func(service string) (limit string, ok bool) {
		var yes []string
		for _, d := range devices {
			list, named := in.ManagementServices[d]
			allowed := !named
			for _, v := range list {
				allowed = allowed || v == service
			}
			if allowed {
				yes = append(yes, d)
			}
		}
		switch {
		case len(yes) == 0:
			return "", false
		case len(yes) == len(devices):
			return "", true
		}
		return "iifname " + quoted(yes) + " ", true
	}
	pingOn, pingOK := on("ping")
	if pingOK && pingOn == "" {
		w("    icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } counter accept comment \"Ping and error messages, IPv4\"")
	} else {
		w("    icmp type { destination-unreachable, time-exceeded, parameter-problem } counter accept comment \"Error messages, IPv4\"")
		if pingOK {
			w("    %sicmp type echo-request counter accept comment \"Ping, IPv4, on the interfaces that answer it\"", pingOn)
		}
	}
	if pingOK && pingOn == "" {
		w("    icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } counter accept comment \"Ping, error messages and neighbour discovery, IPv6\"")
	} else {
		w("    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } counter accept comment \"Error messages and neighbour discovery, IPv6\"")
		if pingOK {
			w("    %sicmpv6 type echo-request counter accept comment \"Ping, IPv6, on the interfaces that answer it\"", pingOn)
		}
	}
	w("    udp sport 67 udp dport 68 counter accept comment \"DHCP answers\"")
	w("    ip6 saddr fe80::/10 udp sport 547 udp dport 546 counter accept comment \"DHCPv6 answers\"")
	a4, a6 := split(in.AdminNetworks, func(p netip.Prefix) bool { return p.Addr().Is4() })
	httpsOn, httpsOK := on("https")
	sshOn, sshOK := on("ssh")
	limited := !(httpsOK && sshOK && httpsOn == "" && sshOn == "")
	// Some management interface is closed to the web interface or to SSH:
	// one rule for each service, on the interfaces that answer it.
	if limited {
		for _, svc := range []struct {
			ok          bool
			limit, name string
			port        int
		}{{httpsOK, httpsOn, "Web interface", 443}, {sshOK, sshOn, "SSH", 22}} {
			switch {
			case !svc.ok:
			case len(in.AdminNetworks) == 0:
				w("    %stcp dport %d counter accept comment \"%s, from any address\"", svc.limit, svc.port, svc.name)
			default:
				if len(a4) > 0 {
					w("    %sip saddr %s tcp dport %d counter accept comment \"%s, from the admin networks (IPv4)\"", svc.limit, set(a4), svc.port, svc.name)
				}
				if len(a6) > 0 {
					w("    %sip6 saddr %s tcp dport %d counter accept comment \"%s, from the admin networks (IPv6)\"", svc.limit, set(a6), svc.port, svc.name)
				}
			}
		}
	}
	switch {
	case limited:
	case len(in.AdminNetworks) == 0:
		w("    tcp dport { 22, 443 } counter accept comment \"Web interface and SSH, from any address\"")
	default:
		if len(a4) > 0 {
			w("    ip saddr %s tcp dport { 22, 443 } counter accept comment \"Web interface and SSH, from the admin networks (IPv4)\"", set(a4))
		}
		if len(a6) > 0 {
			w("    ip6 saddr %s tcp dport { 22, 443 } counter accept comment \"Web interface and SSH, from the admin networks (IPv6)\"", set(a6))
		}
	}
	if snmpOn, snmpOK := on("snmp"); snmpOK && len(in.SNMPFrom) > 0 {
		s4, s6 := split(in.SNMPFrom, func(p netip.Prefix) bool { return p.Addr().Is4() })
		if len(s4) > 0 {
			w("    %sip saddr %s udp dport 161 counter accept comment \"SNMP, from the managers (IPv4)\"", snmpOn, set(s4))
		}
		if len(s6) > 0 {
			w("    %sip6 saddr %s udp dport 161 counter accept comment \"SNMP, from the managers (IPv6)\"", snmpOn, set(s6))
		}
	}
	c4, c6 := split(in.ClusterFrom, func(p netip.Prefix) bool { return p.Addr().Is4() })
	who := "the other member of the cluster"
	if in.ClusterJoin {
		who = "the management network, while the other member is awaited"
	}
	if len(c4) > 0 {
		w("    ip saddr %s tcp dport %d counter accept comment \"Cluster channel, from %s (IPv4)\"", set(c4), ClusterPort, who)
	}
	if len(c6) > 0 {
		w("    ip6 saddr %s tcp dport %d counter accept comment \"Cluster channel, from %s (IPv6)\"", set(c6), ClusterPort, who)
	}
	w("    counter drop comment \"Everything else: dropped\"")
	w("  }")

	// Each outside instance: IKE and ESP from the configured peers only
	// (D69), and the ICMP that path MTU discovery and neighbour discovery
	// need. Everything else addressed to the gateway is dropped.
	for i, o := range in.Outside {
		p4, p6 := split(o.Peers, func(a netip.Addr) bool { return a.Is4() })
		w("  chain outside_%d {", i+1)
		title := o.Label
		if title == "" {
			title = o.Device
		}
		w("    comment %q", "Outside interface "+title)
		if len(p4) > 0 {
			w("    ip saddr %s udp dport { 500, 4500 } counter accept comment \"IKE from the VPN peers (IPv4)\"", set(p4))
			w("    ip saddr %s meta l4proto esp counter accept comment \"ESP from the VPN peers (IPv4)\"", set(p4))
		}
		if len(p6) > 0 {
			w("    ip6 saddr %s udp dport { 500, 4500 } counter accept comment \"IKE from the VPN peers (IPv6)\"", set(p6))
			w("    ip6 saddr %s meta l4proto esp counter accept comment \"ESP from the VPN peers (IPv6)\"", set(p6))
		}
		for _, a := range o.VRRPFrom {
			if a.Is4() {
				w("    ip saddr %s ip protocol vrrp ip ttl 255 counter accept comment \"VRRP from the other member of the cluster, on this link\"", a)
			} else {
				w("    ip6 saddr %s meta l4proto vrrp ip6 hoplimit 255 counter accept comment \"VRRP from the other member of the cluster, on this link\"", a)
			}
		}
		w("    icmp type { destination-unreachable, time-exceeded, parameter-problem } counter accept comment \"Error messages, IPv4 (path MTU discovery)\"")
		w("    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-neighbor-solicit, nd-neighbor-advert } counter accept comment \"Error messages and neighbour discovery, IPv6\"")
		// The answers to a ping the gateway itself sends from this
		// interface (Troubleshooting, D261). An answer nobody asked for
		// is taken in and goes nowhere; the gateway still answers no ping here.
		w("    icmp type echo-reply counter accept comment \"Answers to the gateway's own ping, IPv4\"")
		w("    icmpv6 type echo-reply counter accept comment \"Answers to the gateway's own ping, IPv6\"")
		w("    counter drop comment \"Everything else: dropped\"")
		w("  }")
	}

	// NAT. Static rules rewrite each packet by itself, before routing on
	// the way in and after routing on the way out, so that routes are
	// written with the addresses each side really uses.
	var static, port []NAT
	for _, n := range in.NAT {
		if n.Port {
			port = append(port, n)
		} else {
			static = append(static, n)
		}
	}
	if len(static) > 0 {
		w("  chain nat_in {")
		w("    comment \"Address translation without state, arriving\"")
		w("    type filter hook prerouting priority -290; policy accept;")
		for _, n := range static {
			if n.Peer {
				w("    iifname %q %s counter %s comment %q", n.Device, match("saddr", n.Real), rewrite("saddr", n.SeenAs), n.Name+": the peer's "+n.Real.String()+" is seen as "+n.SeenAs.String())
			} else {
				w("    iifname %q %s counter %s comment %q", n.Device, match("daddr", n.SeenAs), rewrite("daddr", n.Real), n.Name+": "+n.SeenAs.String()+" back to the real "+n.Real.String())
			}
		}
		w("  }")
		w("  chain nat_out {")
		w("    comment \"Address translation without state, leaving\"")
		w("    type filter hook postrouting priority 290; policy accept;")
		for _, n := range static {
			if n.Peer {
				w("    oifname %q %s counter %s comment %q", n.Device, match("daddr", n.SeenAs), rewrite("daddr", n.Real), n.Name+": "+n.SeenAs.String()+" back to the peer's real "+n.Real.String())
			} else {
				w("    oifname %q %s counter %s comment %q", n.Device, match("saddr", n.Real), rewrite("saddr", n.SeenAs), n.Name+": "+n.Real.String()+" is seen as "+n.SeenAs.String())
			}
		}
		w("  }")
	}
	if len(port) > 0 {
		w("  chain nat_port {")
		w("    comment \"Address translation with connection state (port translation)\"")
		w("    type nat hook postrouting priority srcnat; policy accept;")
		for _, n := range port {
			fam := "ip"
			if !n.Real.Addr().Is4() {
				fam = "ip6"
			}
			w("    oifname %q %s counter snat %s to %s comment %q", n.Device, match("saddr", n.Real), fam, n.SeenAs.Addr(), n.Name+": "+n.Real.String()+" hidden behind "+n.SeenAs.Addr().String())
		}
		w("  }")
	}

	// Forwarding is not filtered. Two things only: nothing is ever
	// forwarded to or from management, and TCP connections through a
	// tunnel are told its packet size, per packet and without state.
	w("  chain forward {")
	w("    type filter hook forward priority filter; policy accept;")
	w("    comment \"Traffic passing through the gateway\"")
	w("    iifname %s counter drop comment \"Nothing is forwarded from management\"", mg)
	w("    oifname %s counter drop comment \"Nothing is forwarded to management\"", mg)
	w("    oifname %q tcp flags syn / syn,rst tcp option maxseg size set rt mtu comment \"TCP through a tunnel is told the tunnel's packet size\"", in.TunnelPrefix)
	w("  }")
	w("}")
	return b.String()
}

// Chain is one chain of the filter as the kernel reports it.
type Chain struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	Rules []Rule `json:"rules"`
}

// Rule is one rule with what it has matched so far.
type Rule struct {
	Text    string `json:"text"`    // the rule itself
	What    string `json:"what"`    // in words
	Counted bool   `json:"counted"` // whether the rule counts
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

var (
	reCounter = regexp.MustCompile(` ?counter packets ([0-9]+) bytes ([0-9]+)`)
	reComment = regexp.MustCompile(` ?comment "([^"]*)"$`)
)

// Parse reads the kernel's listing of the product's table ("nft list
// table") into chains and rules with their counters.
func Parse(listing string) []Chain {
	var out []Chain
	var cur *Chain
	for _, line := range strings.Split(listing, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "chain ") && strings.HasSuffix(t, "{"):
			out = append(out, Chain{Name: strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(t, "chain "), "{"))})
			cur = &out[len(out)-1]
		case cur == nil || t == "":
		case t == "}":
			cur = nil
		case strings.HasPrefix(t, "type "):
		case strings.HasPrefix(t, "comment "):
			if m := reComment.FindStringSubmatch(" " + t); m != nil {
				cur.Title = m[1]
			}
		default:
			r := Rule{}
			if m := reComment.FindStringSubmatch(t); m != nil {
				r.What = m[1]
				t = strings.TrimSpace(t[:len(t)-len(m[0])])
			}
			if m := reCounter.FindStringSubmatch(t); m != nil {
				r.Counted = true
				r.Packets, _ = strconv.ParseUint(m[1], 10, 64)
				r.Bytes, _ = strconv.ParseUint(m[2], 10, 64)
				t = strings.Replace(t, m[0], "", 1)
			}
			r.Text = strings.TrimSpace(t)
			cur.Rules = append(cur.Rules, r)
		}
	}
	return out
}
