// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"roswell-vpn-gateway/internal/bgpopt"
	"sort"
	"strings"

	"roswell-vpn-gateway/internal/model"
)

// Problem is one thing wrong with a configuration, in words for the admin.
type Problem struct {
	Where string // the object, e.g. "VPN Connection aws-1"
	Text  string
}

func (p Problem) String() string { return p.Where + ": " + p.Text }

type problems []Problem

func (ps *problems) add(where, format string, a ...any) {
	*ps = append(*ps, Problem{Where: where, Text: fmt.Sprintf(format, a...)})
}

func parseAddrs(ps *problems, where string, list []string) []netip.Prefix {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil:
			ps.add(where, "address %q is not an address with a prefix length, such as 192.0.2.1/24", s)
		case seen[p]:
			ps.add(where, "address %s is in the list two times", s)
		default:
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// Validate checks the whole configuration and returns every problem found.
// A configuration with problems is never applied.
func (c *Config) Validate() []Problem {
	vd := &validation{c: c}
	vd.virtualRouters()
	vd.interfaces()
	vd.loopbacks()
	vd.tunnelInterfaces()
	vd.staticRoutes()
	vd.natRules()
	vd.tagsAndAddresses()
	vd.cryptoProfiles()
	vd.prefixLists()
	vd.loginPage()
	vd.bgpLists()
	vd.routeMaps()
	vd.redistribution()
	vd.peerProfiles()
	vd.bfdProfiles()
	vd.bgp()
	vd.ospf()
	vd.vpnConnections()
	// An address in use as a Local Address cannot disappear, and a label
	// in use cannot either: both are covered above, since the VPN
	// Connection that names them fails.

	c.validateSystem(&vd.ps)
	c.validateWeb(&vd.ps)

	sort.SliceStable(vd.ps, func(i, j int) bool { return vd.ps[i].Where < vd.ps[j].Where })
	return vd.ps
}

// validation is one run of Validate: the configuration, the problems
// found, and what one part of the check learns for those after it (S2).
type validation struct {
	c  *Config
	ps problems

	vrs             map[string]bool
	outside         map[string][]netip.Prefix
	tunnels         map[string]*TunnelInterface
	claim           func(where string, addrs []netip.Prefix)
	prefixListsSeen map[string]bool
	asPathLists     map[string]bool
	communityLists  map[string]string
	routeMapsSeen   map[string]bool
	redMaps         func(where string, red []string, maps map[string]string, ospf bool)
}

// virtualRouters checks the names of the Virtual Routers, and the admin networks of management.
func (vd *validation) virtualRouters() {
	c, ps := vd.c, &vd.ps
	vrs := map[string]bool{}
	for _, v := range c.VirtualRouters {
		where := "Virtual Router " + v.Name
		if _, ok := VRNumber(v.Name); !ok {
			ps.add(where, "the name must be VR- and a number of at least two digits, such as VR-01")
		}
		if vrs[v.Name] {
			ps.add(where, "this name is defined two times")
		}
		vrs[v.Name] = true
	}

	for _, n := range c.Management.AdminNetworks {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			ps.add("management", "admin network %q is not a network, such as 172.30.0.0/16", n)
		} else if p != p.Masked() {
			ps.add("management", "admin network %s has host bits set. Did you mean %s?", n, p.Masked())
		}
	}
	vd.vrs = vrs
}

// interfaces checks the interfaces: labels, routing instances and addresses.
func (vd *validation) interfaces() {
	c, ps := vd.c, &vd.ps
	vrs := vd.vrs
	// Interfaces.
	labels := map[string]bool{}
	owner := map[netip.Addr]string{} // an address belongs to one interface
	claim := func(where string, addrs []netip.Prefix) {
		for _, a := range addrs {
			if o, dup := owner[a.Addr()]; dup {
				ps.add(where, "address %s is already on %s", a.Addr(), o)
			}
			owner[a.Addr()] = where
		}
	}
	outside := map[string][]netip.Prefix{}
	for _, in := range c.Interfaces {
		where := "interface " + in.Label
		ref, okLabel := ParseInterface(in.Label)
		if !okLabel {
			ps.add(where, "the label must be OUT-0001 to OUT-0998 or IN-0001 to IN-9999")
			continue
		}
		isOut := ref.Outside
		if labels[in.Label] {
			ps.add(where, "this name is defined two times")
		}
		labels[in.Label] = true
		addrs := parseAddrs(ps, where, in.Addresses)
		claim(where, addrs)
		if in.MTU != 0 && (in.MTU < 1280 || in.MTU > 9216) {
			ps.add(where, "MTU %d is not in the range 1280 to 9216", in.MTU)
		}
		if isOut {
			outside[in.Label] = addrs
			if in.VirtualRouter != "" {
				ps.add(where, "an Outside interface is in its own outside routing instance. Remove the Virtual Router")
			}
			fam := map[bool]bool{}
			for _, g := range in.Gateways {
				a, err := ParseAddr(g)
				if err != nil {
					ps.add(where, "gateway %q is not an IP address", g)
					continue
				}
				if fam[a.Is4()] {
					ps.add(where, "there is more than one gateway for %s", famName(a.Is4()))
				}
				fam[a.Is4()] = true
				onLink := false
				for _, p := range addrs {
					onLink = onLink || p.Contains(a)
				}
				if !onLink && !a.IsLinkLocalUnicast() {
					ps.add(where, "gateway %s is not in a network of this interface", a)
				}
			}
		} else {
			if len(in.Gateways) > 0 {
				ps.add(where, "only an Outside interface can have gateways. Use a static route in the Virtual Router")
			}
			if !vrs[in.VirtualRouter] {
				ps.add(where, "Virtual Router %q does not exist", in.VirtualRouter)
			}
		}
	}
	vd.claim, vd.outside = claim, outside
}

// loopbacks checks the loopback interfaces.
func (vd *validation) loopbacks() {
	c, ps := vd.c, &vd.ps
	vrs, claim := vd.vrs, vd.claim
	// Loopbacks.
	loops := map[string]*Loopback{}
	for i := range c.Loopbacks {
		l := &c.Loopbacks[i]
		where := "loopback " + l.Label()
		if l.ID < 1 || l.ID > MaxInside {
			ps.add(where, "the loopback ID must be 1 to 9999")
			continue
		}
		if loops[l.Label()] != nil {
			ps.add(where, "this name is defined two times")
		}
		loops[l.Label()] = l
		if !vrs[l.VirtualRouter] {
			ps.add(where, "Virtual Router %q does not exist", l.VirtualRouter)
		}
		claim(where, parseAddrs(ps, where, l.Addresses))
	}
}

// tunnelInterfaces checks the Tunnel Interfaces.
func (vd *validation) tunnelInterfaces() {
	c, ps := vd.c, &vd.ps
	vrs, claim := vd.vrs, vd.claim
	// Tunnel Interfaces.
	tunnels := map[string]*TunnelInterface{}
	for i := range c.TunnelInterfaces {
		t := &c.TunnelInterfaces[i]
		where := "Tunnel Interface " + t.Label()
		if t.ID < 1 || t.ID > MaxInside {
			ps.add(where, "the tunnel ID must be 1 to 9999")
			continue
		}
		if tunnels[t.Label()] != nil {
			ps.add(where, "this name is defined two times")
		}
		tunnels[t.Label()] = t
		if !vrs[t.VirtualRouter] {
			ps.add(where, "Virtual Router %q does not exist", t.VirtualRouter)
		}
		claim(where, parseAddrs(ps, where, t.Addresses))
		if t.MTU != 0 && (t.MTU < 1280 || t.MTU > 9216) {
			ps.add(where, "MTU %d is not in the range 1280 to 9216", t.MTU)
		}
	}
	vd.tunnels = tunnels
}

// staticRoutes checks the static routes of each Virtual Router.
func (vd *validation) staticRoutes() {
	c, ps := vd.c, &vd.ps
	tunnels := vd.tunnels
	// Static routes.
	for _, v := range c.VirtualRouters {
		for _, r := range v.StaticRoutes {
			where := fmt.Sprintf("Virtual Router %s, route %s", v.Name, r.Destination)
			dst, err := netip.ParsePrefix(r.Destination)
			if err != nil {
				ps.add(where, "the destination is not a network, such as 10.0.0.0/8")
				continue
			}
			if dst != dst.Masked() {
				ps.add(where, "the destination has host bits set. Did you mean %s?", dst.Masked())
			}
			// The number of a route is the routing daemon's administrative
			// distance (D129), which is 1 to 255. Not set: 10.
			if r.Metric < 0 || r.Metric > 255 {
				ps.add(where, "the administrative distance (the key metric) %d is not in the range 1 to 255", r.Metric)
			}
			inVR := func(label string) bool {
				if t := tunnels[label]; t != nil {
					return t.VirtualRouter == v.Name
				}
				if in := c.Interface(label); in != nil {
					return in.VirtualRouter == v.Name
				}
				return false
			}
			switch r.NextHop {
			case NextHopDiscard:
			case NextHopInterface, NextHopIP:
				if !inVR(r.Interface) {
					ps.add(where, "interface %q is not an interface of this Virtual Router", r.Interface)
				}
				if r.NextHop == NextHopIP {
					gw, err := ParseAddr(r.Gateway)
					if err != nil {
						ps.add(where, "gateway %q is not an IP address", r.Gateway)
					} else if gw.Is4() != dst.Addr().Is4() {
						ps.add(where, "the gateway and the destination are of different address families")
					}
				}
			default:
				ps.add(where, "the next hop must be ip, interface or discard")
			}
		}
	}
}

// natRules checks the NAT rules (SPEC §7, D45).
func (vd *validation) natRules() {
	c, ps := vd.c, &vd.ps
	tunnels := vd.tunnels
	// NAT rules (SPEC §7, D45).
	for _, v := range c.VirtualRouters {
		seenName := map[string]bool{}
		type span struct {
			iface, side string
			real, seen  netip.Prefix
			name        string
		}
		var spans []span
		// A rule that is still in the Virtual Router could not be moved to
		// a VPN Connection when the configuration was read (D164).
		for _, n := range v.NAT {
			ps.add(fmt.Sprintf("Virtual Router %s, NAT rule %s", v.Name, n.Name),
				"the rule is on %s, which is not the Tunnel Interface of a VPN Connection. A NAT rule is part of a VPN Connection and applies on its Tunnel Interface. Remove this rule, or add it to the VPN Connection", n.Interface)
		}
		for _, pn := range c.NATOf(v.Name) {
			n := pn.NATRule
			where := fmt.Sprintf("VPN Connection %s, NAT rule %s", pn.VPN, n.Name)
			if !reName.MatchString(n.Name) {
				ps.add(where, "the name must start with a letter or digit. It can have letters, digits, dots, dashes and underscores")
			}
			if seenName[n.Name] {
				ps.add(where, "this name is defined two times. A rule name can occur only one time in a Virtual Router")
			}
			seenName[n.Name] = true
			inVR := false
			if t := tunnels[n.Interface]; t != nil {
				inVR = t.VirtualRouter == v.Name
			} else if in := c.Interface(n.Interface); in != nil {
				inVR = in.VirtualRouter == v.Name
			}
			if !inVR {
				ps.add(where, "interface %q is not a Tunnel Interface or Inside interface of this Virtual Router", n.Interface)
			}
			real, err := netip.ParsePrefix(n.Real)
			if err != nil {
				ps.add(where, "the real network %q is not a network, such as 10.1.0.0/24", n.Real)
				continue
			}
			if real != real.Masked() {
				ps.add(where, "the real network has host bits set. Did you mean %s?", real.Masked())
				continue
			}
			side := n.NATSide()
			switch n.Type {
			case NATStatic:
				if side != NATLocal && side != NATPeer {
					ps.add(where, "the side must be local or peer")
				}
				seen, err := netip.ParsePrefix(n.SeenAs)
				switch {
				case err != nil:
					ps.add(where, "\"seen as\" %q is not a network, such as 172.16.1.0/24", n.SeenAs)
					continue
				case seen != seen.Masked():
					ps.add(where, "\"seen as\" has host bits set. Did you mean %s?", seen.Masked())
					continue
				case seen.Addr().Is4() != real.Addr().Is4():
					ps.add(where, "the real network and \"seen as\" are of different address families")
					continue
				case seen.Bits() != real.Bits():
					ps.add(where, "the real network is a /%d and \"seen as\" is a /%d. A static rule maps each address to one other address, thus the two networks must have the same size", real.Bits(), seen.Bits())
					continue
				case seen == real:
					ps.add(where, "the real network and \"seen as\" are the same. The rule has no effect")
					continue
				}
				for _, o := range spans {
					if o.iface != n.Interface || o.side != side {
						continue
					}
					if o.real.Overlaps(real) {
						ps.add(where, "its real network overlaps the real network of rule %s on the same interface", o.name)
					}
					if o.seen.IsValid() && o.seen.Overlaps(seen) {
						ps.add(where, "its \"seen as\" network overlaps the \"seen as\" network of rule %s on the same interface", o.name)
					}
				}
				spans = append(spans, span{n.Interface, side, real, seen, n.Name})
			case NATPort:
				// Connection state is kept apart per Virtual Router, in a
				// zone with its number; the kernel has 65535 of them.
				if num, ok := VRNumber(v.Name); ok && num > 65535 {
					ps.add(where, "a port rule must be in a Virtual Router with a number of 65535 or less")
				}
				if n.Side != "" && n.Side != NATLocal {
					ps.add(where, "a port rule always translates the addresses of this site. Remove the side")
				}
				a, err := ParseAddr(n.SeenAs)
				switch {
				case err != nil:
					ps.add(where, "\"seen as\" %q is not an IP address. A port rule hides the network behind one address", n.SeenAs)
				case a.Is4() != real.Addr().Is4():
					ps.add(where, "the real network and \"seen as\" are of different address families")
				}
				for _, o := range spans {
					if o.iface == n.Interface && o.side == NATLocal && o.real.Overlaps(real) {
						ps.add(where, "its real network overlaps the real network of rule %s on the same interface", o.name)
					}
				}
				spans = append(spans, span{n.Interface, NATLocal, real, netip.Prefix{}, n.Name})
			default:
				ps.add(where, "the type must be static or port")
			}
		}
	}
}

// tagsAndAddresses checks the tags and the address objects (SPEC §5).
func (vd *validation) tagsAndAddresses() {
	c, ps := vd.c, &vd.ps
	// Tags and address objects (SPEC §5).
	seenTag := map[string]bool{}
	for _, t := range c.Tags {
		where := "Tag " + t.Name
		if !objectName.MatchString(t.Name) {
			ps.add(where, "the name must start with a letter. It can have up to 63 letters, digits, - _ and .")
		}
		if seenTag[t.Name] {
			ps.add(where, "there are two tags with this name")
		}
		seenTag[t.Name] = true
		good := false
		for _, col := range TagColors {
			good = good || col == t.Color
		}
		if !good {
			ps.add(where, "the color must be one of %s", strings.Join(TagColors, ", "))
		}
	}
	tagged := func(where string, tags []string) {
		for _, t := range tags {
			if !seenTag[t] {
				ps.add(where, "there is no tag %q", t)
			}
		}
	}
	seenAddr := map[string]bool{}
	for _, a := range c.Addresses {
		where := "Address " + a.Name
		if !objectName.MatchString(a.Name) {
			ps.add(where, "the name must start with a letter. It can have up to 63 letters, digits, - _ and .")
		}
		if seenAddr[a.Name] {
			ps.add(where, "there are two addresses with this name")
		}
		seenAddr[a.Name] = true
		switch a.Kind() {
		case "":
			ps.add(where, "%q is not an address (192.0.2.5), a network (10.1.0.0/16) or a host name (vpn.example.net)", a.Value)
		case AddressNetwork:
			if p, _ := netip.ParsePrefix(a.Value); p != p.Masked() {
				ps.add(where, "%s has bits set after its prefix length. Did you mean %s, or the single address %s?", a.Value, p.Masked(), p.Addr())
			}
		}
		tagged(where, a.Tags)
	}
	for _, v := range c.VPNConnections {
		tagged("VPN Connection "+v.Name, v.Tags)
		// The identities are written into strongSwan's configuration
		// (D293): each must be what its type says, and nothing that
		// could end the line it is written on.
		for _, id := range []struct {
			what string
			id   model.ID
		}{{"Local ID", v.LocalID}, {"Peer ID", v.PeerID}} {
			if msg := CheckIKEID(id.id); msg != "" {
				ps.add("VPN Connection "+v.Name, "%s: %s", id.what, msg)
			}
		}
	}
	for _, in := range c.Interfaces {
		tagged("interface "+in.Label, in.Tags)
	}
	for _, t := range c.TunnelInterfaces {
		tagged("Tunnel Interface "+t.Label(), t.Tags)
	}
	for _, l := range c.Loopbacks {
		tagged("loopback "+l.Label(), l.Tags)
	}
	for _, v := range c.VirtualRouters {
		tagged("Virtual Router "+v.Name, v.Tags)
	}
}

// cryptoProfiles checks the crypto profiles of the admin's own (SPEC §5).
func (vd *validation) cryptoProfiles() {
	c, ps := vd.c, &vd.ps
	// Crypto profiles of the admin's own (SPEC §5). The built-in ones are
	// templates: their names are taken.
	builtin := map[string]bool{}
	for _, p := range model.BuiltinIKEProfiles() {
		builtin[p.Name] = true
	}
	for _, p := range model.BuiltinIPsecProfiles() {
		builtin[p.Name] = true
	}
	profile := func(kind, name string, seen map[string]bool, issues []model.Issue) {
		where := kind + " " + name
		switch {
		case !reName.MatchString(name):
			ps.add(where, "the name must start with a letter or digit. It can have up to 63 letters, digits, - _ and .")
		case builtin[name]:
			ps.add(where, "this is the name of a built-in profile. Give the copy a different name")
		case seen[name]:
			ps.add(where, "there are two profiles with this name")
		}
		seen[name] = true
		for _, i := range issues {
			if i.Level == model.Error {
				ps.add(where, "%s: %s", i.Field, i.Msg)
			}
		}
	}
	seenIKE, seenESP := map[string]bool{}, map[string]bool{}
	for i := range c.IKEProfiles {
		profile("IKE Crypto Profile", c.IKEProfiles[i].Name, seenIKE, model.CheckIKEProfile(&c.IKEProfiles[i]))
	}
	for i := range c.IPsecProfiles {
		profile("IPSec Crypto Profile", c.IPsecProfiles[i].Name, seenESP, model.CheckIPsecProfile(&c.IPsecProfiles[i]))
	}
}

// prefixLists checks the prefix lists (SPEC §6).
func (vd *validation) prefixLists() {
	c, ps := vd.c, &vd.ps
	// Prefix lists and route maps (SPEC §6).
	seenPL := map[string]bool{}
	for _, l := range c.PrefixLists {
		where := "Prefix list " + l.Name
		if !policyName.MatchString(l.Name) {
			ps.add(where, "the name must start with a letter. It can have up to 32 letters, digits, - and _")
		}
		if seenPL[l.Name] {
			ps.add(where, "there are two prefix lists with this name")
		}
		seenPL[l.Name] = true
		if len(l.Entries) == 0 {
			ps.add(where, "the list has no entry. Add a network or delete the list")
		}
		for i, e := range l.Entries {
			ew := fmt.Sprintf("%s, entry %d", where, i+1)
			if e.Action != "" && e.Action != Permit && e.Action != Deny {
				ps.add(ew, "the action must be permit or deny")
			}
			p, err := netip.ParsePrefix(e.Prefix)
			if err != nil {
				ps.add(ew, "%q is not a network such as 10.1.0.0/16 or 2001:db8::/32", e.Prefix)
				continue
			}
			if p != p.Masked() {
				ps.add(ew, "%s has bits set after its prefix length. Did you mean %s?", e.Prefix, p.Masked())
			}
			max := p.Addr().BitLen()
			if e.GE != 0 && (e.GE <= p.Bits() || e.GE > max) {
				ps.add(ew, "the shortest length must be from %d to %d", p.Bits()+1, max)
			}
			if e.LE != 0 && (e.LE <= p.Bits() || e.LE > max) {
				ps.add(ew, "the longest length must be from %d to %d", p.Bits()+1, max)
			}
			if e.GE != 0 && e.LE != 0 && e.GE > e.LE {
				ps.add(ew, "the shortest length cannot be more than the longest length")
			}
		}
	}
	c.validateSNMP(ps)
	c.validateSyslog(ps)
	c.validateAlerts(ps)
	c.validateBackups(ps)
	c.validateUpdates(ps)
	c.validateAdminAuth(ps)
	c.validateRADIUS(ps)
	c.validateTACACS(ps)
	c.validateLLDP(ps)
	c.validateClusterAddresses(ps)
	vd.prefixListsSeen = seenPL
}

// loginPage checks the notice and the pictures of the login page (D239).
func (vd *validation) loginPage() {
	c, ps := vd.c, &vd.ps
	// The notice of the login page (D239).
	if n := c.LoginNotice; n != nil && (len(*n) > MaxLoginNotice || strings.ContainsRune(*n, 0)) {
		ps.add("Login page", "the notice can have up to %d characters of text", MaxLoginNotice)
	}
	for which, hash := range c.LoginImages {
		if which != "background" && which != "logo" {
			ps.add("Login page", "%q is not a picture of the login page (background, logo)", which)
		} else if !loginImageName.MatchString(hash) {
			ps.add("Login page", "the name of the %s must be the SHA-256 of its content (64 hexadecimal digits)", which)
		}
	}
}

// bgpLists checks the AS path lists and the community lists (D227).
func (vd *validation) bgpLists() {
	c, ps := vd.c, &vd.ps
	// AS path lists and community lists (D227).
	seenAP, seenCL := map[string]bool{}, map[string]string{}
	entries := func(where string, list []ListEntry, ok func(string) string) {
		if len(list) == 0 {
			ps.add(where, "the list has no entry. Add an entry or delete the list")
		}
		if len(list) > 200 {
			ps.add(where, "the list has more than 200 entries. The maximum is 200")
		}
		for i, e := range list {
			ew := fmt.Sprintf("%s, entry %d", where, i+1)
			if e.Action != "" && e.Action != Permit && e.Action != Deny {
				ps.add(ew, "the action must be permit or deny")
			}
			if msg := ok(strings.TrimSpace(e.Value)); msg != "" {
				ps.add(ew, "%s", msg)
			}
		}
	}
	expression := func(v string) string {
		if !listRegex.MatchString(v) {
			return fmt.Sprintf("%q is not a regular expression that the gateway accepts. It can have up to 120 digits, letters, spaces and these characters: ^ $ _ . * + ? ( ) [ ] | : -", v)
		}
		if _, err := regexp.Compile(strings.ReplaceAll(v, "_", " ")); err != nil {
			return fmt.Sprintf("%q is not a regular expression", v)
		}
		return ""
	}
	for _, l := range c.ASPathLists {
		where := "AS path list " + l.Name
		if !policyName.MatchString(l.Name) {
			ps.add(where, "the name must start with a letter. It can have up to 32 letters, digits, - and _")
		}
		if seenAP[l.Name] {
			ps.add(where, "there are two AS path lists with this name")
		}
		seenAP[l.Name] = true
		entries(where, l.Entries, expression)
	}
	for _, l := range c.CommunityLists {
		where := "Community list " + l.Name
		if !policyName.MatchString(l.Name) {
			ps.add(where, "the name must start with a letter. It can have up to 32 letters, digits, - and _")
		}
		if _, dup := seenCL[l.Name]; dup {
			ps.add(where, "there are two community lists with this name")
		}
		kind := l.KindOf()
		seenCL[l.Name] = kind
		if kind != CommunityStandard && kind != CommunityLarge && kind != CommunityExtended {
			ps.add(where, "the type must be standard, large or extended")
			continue
		}
		entries(where, l.Entries, func(v string) string {
			if l.Regex {
				return expression(v)
			}
			words := strings.Fields(v)
			if len(words) == 0 || len(words) > 16 {
				return "an entry must have 1 to 16 communities"
			}
			for i, w := range words {
				switch kind {
				case CommunityStandard:
					if !ValidCommunity(w) {
						return fmt.Sprintf("%q is not a community. Write two numbers, such as 65001:100, or no-export, no-advertise or local-AS", w)
					}
				case CommunityLarge:
					if !bgpopt.ValidLargeCommunity(w) {
						return fmt.Sprintf("%q is not a large community. Write three numbers, such as 65001:100:1", w)
					}
				case CommunityExtended:
					// "rt 65001:100" or "soo 65001:100", one or more pairs.
					if i%2 == 0 {
						if w != "rt" && w != "soo" {
							return "write an extended community as rt 65001:100 or soo 65001:100"
						}
						if i == len(words)-1 {
							return "write an extended community as rt 65001:100 or soo 65001:100"
						}
					} else if !bgpopt.ValidExtCommunity(w) {
						return fmt.Sprintf("%q does not have the format 65001:100 or 10.0.0.1:100", w)
					}
				}
			}
			return ""
		})
	}
	vd.asPathLists, vd.communityLists = seenAP, seenCL
}

// routeMaps checks the route maps.
func (vd *validation) routeMaps() {
	c, ps := vd.c, &vd.ps
	seenPL, seenAP, seenCL := vd.prefixListsSeen, vd.asPathLists, vd.communityLists
	seenRM := map[string]bool{}
	for _, m := range c.RouteMaps {
		where := "Route map " + m.Name
		if !policyName.MatchString(m.Name) {
			ps.add(where, "the name must start with a letter. It can have up to 32 letters, digits, - and _")
		}
		if seenRM[m.Name] {
			ps.add(where, "there are two route maps with this name")
		}
		seenRM[m.Name] = true
		if len(m.Rules) == 0 {
			ps.add(where, "the route map has no rule, thus it refuses every route. Add a rule or delete the route map")
		}
		for i, r := range m.Rules {
			rw := fmt.Sprintf("%s, rule %d", where, i+1)
			if r.Action != "" && r.Action != Permit && r.Action != Deny {
				ps.add(rw, "the action must be permit or deny")
			}
			if r.PrefixList != "" && !seenPL[r.PrefixList] {
				ps.add(rw, "there is no prefix list %q", r.PrefixList)
			}
			// What the further settings of the rule name must exist (D227).
			opt := bgpopt.Set(r.Options)
			for _, ref := range bgpopt.Refs(bgpopt.ScopeRouteMap, opt) {
				kindOf := map[string]string{bgpopt.RefCommunity: CommunityStandard, bgpopt.RefLargeCommunity: CommunityLarge, bgpopt.RefExtCommunity: CommunityExtended}
				switch ref[0] {
				case bgpopt.RefPrefixList:
					if !seenPL[ref[1]] {
						ps.add(rw, "there is no prefix list %q", ref[1])
					}
				case bgpopt.RefASPath:
					if !seenAP[ref[1]] {
						ps.add(rw, "there is no AS path list %q", ref[1])
					}
				case bgpopt.RefCommunity, bgpopt.RefLargeCommunity, bgpopt.RefExtCommunity:
					if k, ok := seenCL[ref[1]]; !ok {
						ps.add(rw, "there is no community list %q", ref[1])
					} else if k != kindOf[ref[0]] {
						ps.add(rw, "community list %s is of the type %s, but the type %s is necessary here", ref[1], k, kindOf[ref[0]])
					}
				case bgpopt.RefRouteMap:
					if ref[1] == m.Name {
						ps.add(rw, "a route map cannot call itself")
					} else if c.RouteMap(ref[1]) == nil {
						ps.add(rw, "there is no route map %q to call", ref[1])
					}
				}
			}
			if n, ok := opt.Int("on_match_rule"); ok && (int(n) <= i+1 || int(n) > len(m.Rules)) {
				ps.add(rw, "Continue: Go to Rule must name a later rule of this route map (%d to %d)", i+2, len(m.Rules))
			}
			if r.IsDeny() {
				for _, o := range bgpopt.Options(bgpopt.ScopeRouteMap) {
					if o.Tab == "set" && opt.Has(o.Key) {
						ps.add(rw, "a Deny rule cannot have settings on the Set tab")
						break
					}
				}
			}
			if len(r.Prepend) > 10 {
				ps.add(rw, "you can add a maximum of 10 AS numbers to the path")
			}
			for _, as := range r.Prepend {
				if as == 0 {
					ps.add(rw, "an AS number added to the path must be 1 to 4294967295")
				}
			}
			if r.IsDeny() && (r.LocalPreference != 0 || r.Metric != nil || len(r.Prepend) > 0 || len(r.Communities) > 0) {
				ps.add(rw, "a Deny rule cannot have settings on the Set tab")
			}
			if r.Community != "" && !ValidCommunity(r.Community) {
				ps.add(rw, "%q is not a community. Write two numbers, such as 65001:100, or no-export, no-advertise or local-AS", r.Community)
			}
			if len(r.Communities) > 16 {
				ps.add(rw, "a rule can put a maximum of 16 communities on a route")
			}
			for _, cm := range r.Communities {
				if !ValidCommunity(cm) {
					ps.add(rw, "%q is not a community. Write two numbers, such as 65001:100, or no-export, no-advertise or local-AS", cm)
				}
			}
			if r.ReplaceCommunities && len(r.Communities) == 0 {
				ps.add(rw, "the rule replaces the communities of the routes, but it gives no community to put in their place")
			}
		}
	}
	vd.routeMapsSeen = seenRM
}

// redistribution checks the check of the route maps a redistribution names.
func (vd *validation) redistribution() {
	c, ps := vd.c, &vd.ps
	seenRM := vd.routeMapsSeen
	// A route map named for a redistribution must exist, and the origin
	// must be one that is redistributed.
	redMaps := func(where string, red []string, maps map[string]string, ospf bool) {
		origins := make([]string, 0, len(maps))
		for what := range maps {
			origins = append(origins, what)
		}
		sort.Strings(origins)
		for _, what := range origins {
			name, found := maps[what], false
			for _, r := range red {
				found = found || r == what
			}
			if !found {
				ps.add(where, "a route map is set for %s routes, but these routes are not announced", what)
			}
			if !seenRM[name] {
				ps.add(where, "there is no route map %q (named for %s routes)", name, what)
			} else if m := c.RouteMap(name); ospf && m != nil && m.BGPOnly() {
				// OSPF's program drops a match it does not know, and a
				// rule without its match accepts every route (D148).
				ps.add(where, "route map %s has a rule about a community or the AS path. Only BGP knows these properties of a route. OSPF cannot announce routes through this route map", name)
			}
		}
	}
	vd.redMaps = redMaps
}

// peerProfiles checks the BGP peer profiles (D214).
func (vd *validation) peerProfiles() {
	c, ps := vd.c, &vd.ps
	seenPL, seenRM := vd.prefixListsSeen, vd.routeMapsSeen
	// BGP peer profiles and BFD profiles (D214).
	seenProfile := map[string]bool{}
	for i := range c.BGPPeerProfiles {
		g := &c.BGPPeerProfiles[i]
		gw := "BGP peer profile " + g.Name
		switch {
		case !policyName.MatchString(g.Name):
			ps.add(gw, "the name must start with a letter. It can have up to 32 letters, digits, hyphens and underscores")
		case seenProfile[g.Name]:
			ps.add(gw, "this name is defined two times")
		}
		seenProfile[g.Name] = true
		if g.UpdateSource != "" {
			ps.add(gw, "set the update source interface on each neighbor, not in the peer profile. An interface is in only one Virtual Router")
		}
		if (g.Keepalive == 0) != (g.Hold == 0) {
			ps.add(gw, "set Keepalive and Hold Time together, or set neither of them")
		} else if g.Hold != 0 && (g.Keepalive < 1 || g.Hold < 3 || g.Hold > 65535 || g.Keepalive*3 > g.Hold) {
			ps.add(gw, "Hold Time must be 3 to 65535 seconds and at least three times Keepalive")
		}
		for _, msg := range g.Neighbor.Check() {
			ps.add(gw, "%s", msg)
		}
		if g.Multihop < 0 || g.Multihop > 255 {
			ps.add(gw, "eBGP Multihop must be 1 to 255")
		}
		if g.Password != "" && (len(g.Password) > 80 || strings.ContainsAny(g.Password, " \t\r\n")) {
			ps.add(gw, "the password can have up to 80 characters and no spaces")
		}
		if len(g.Description) > 80 || strings.ContainsAny(g.Description, "\r\n") {
			ps.add(gw, "the description can have up to 80 characters on one line")
		}
		for _, set := range []struct {
			scope bgpopt.Scope
			s     bgpopt.Set
		}{{bgpopt.ScopePeer, g.Opt()}, {bgpopt.ScopePeerAF, g.Family(FamilyIPv4)}, {bgpopt.ScopePeerAF, g.Family(FamilyIPv6)}} {
			for _, r := range bgpopt.Refs(set.scope, set.s) {
				switch {
				case r[0] == bgpopt.RefRouteMap && !seenRM[r[1]]:
					ps.add(gw, "there is no route map %q", r[1])
				case r[0] == bgpopt.RefPrefixList && !seenPL[r[1]]:
					ps.add(gw, "there is no prefix list %q", r[1])
				case r[0] == bgpopt.RefBFD && c.BFDProfile(r[1]) == nil:
					ps.add(gw, "there is no BFD profile %q", r[1])
				}
			}
		}
	}
}

// bfdProfiles checks the BFD profiles (D214).
func (vd *validation) bfdProfiles() {
	c, ps := vd.c, &vd.ps
	seenBFD := map[string]bool{}
	for _, f := range c.BFDProfiles {
		fw := "BFD profile " + f.Name
		switch {
		case !policyName.MatchString(f.Name):
			ps.add(fw, "the name must start with a letter. It can have up to 32 letters, digits, hyphens and underscores")
		case seenBFD[f.Name]:
			ps.add(fw, "this name is defined two times")
		case IsBuiltinBFD(f.Name):
			ps.add(fw, "this is the name of a built-in BFD profile. Give this profile a different name")
		}
		seenBFD[f.Name] = true
	}
}

// bgp checks BGP in each Virtual Router (SPEC §6).
func (vd *validation) bgp() {
	c, ps := vd.c, &vd.ps
	seenPL, seenRM, redMaps := vd.prefixListsSeen, vd.routeMapsSeen, vd.redMaps
	// BGP (SPEC §6).
	for _, v := range c.VirtualRouters {
		if v.BGP == nil {
			continue
		}
		where := "Virtual Router " + v.Name + ", BGP"
		b := v.BGP
		// BGP that is switched off may wait for its AS number (D210).
		if b.ASN == 0 && b.IsEnabled() {
			ps.add(where, "BGP is enabled. Set Local AS (1 to 4294967295)")
		}
		if b.RouterID != "" {
			if a, err := ParseAddr(b.RouterID); err != nil || !a.Is4() {
				ps.add(where, "router ID %q must have the format of an IPv4 address, such as 10.255.0.1", b.RouterID)
			}
		}
		refs := func(at string, scope bgpopt.Scope, set bgpopt.Set) {
			for _, r := range bgpopt.Refs(scope, set) {
				switch {
				case r[0] == bgpopt.RefRouteMap && !seenRM[r[1]]:
					ps.add(at, "there is no route map %q", r[1])
				case r[0] == bgpopt.RefPrefixList && !seenPL[r[1]]:
					ps.add(at, "there is no prefix list %q", r[1])
				case r[0] == bgpopt.RefBFD && c.BFDProfile(r[1]) == nil:
					ps.add(at, "there is no BFD profile %q", r[1])
				case r[0] == bgpopt.RefVR && (c.VR(r[1]) == nil || r[1] == v.Name):
					ps.add(at, "%q is not a different Virtual Router of this gateway", r[1])
				}
			}
		}
		prefix := func(at, what, text string, seen map[netip.Prefix]bool) {
			p, err := netip.ParsePrefix(text)
			switch {
			case err != nil:
				ps.add(at, "%s %q is not a network, such as 10.1.0.0/24", what, text)
			case p != p.Masked():
				ps.add(at, "%s %s has host bits set. Did you mean %s?", what, text, p.Masked())
			case seen[p]:
				ps.add(at, "%s %s is in the list two times", what, text)
			default:
				seen[p] = true
			}
		}
		seenNet, seenAgg := map[netip.Prefix]bool{}, map[netip.Prefix]bool{}
		for _, n := range b.Networks {
			prefix(where, "network", n.Prefix, seenNet)
			if p, err := netip.ParsePrefix(n.Prefix); err == nil && p.Addr().Is6() && n.Options.Bool("backdoor") {
				ps.add(where+" network "+n.Prefix, "only an IPv4 network can be a backdoor")
			}
			refs(where+" network "+n.Prefix, bgpopt.ScopeNetwork, n.Options)
		}
		for _, n := range b.Aggregates {
			prefix(where, "aggregate", n.Prefix, seenAgg)
			refs(where+" aggregate "+n.Prefix, bgpopt.ScopeAggregate, n.Options)
		}
		redMaps(where, b.Redistribute, b.RedistributeMaps, false)
		seenRed := map[string]bool{}
		for _, r := range b.Redistribute {
			if (r != "connected" && r != "static" && r != "ospf" && r != "kernel" && r != "local") || seenRed[r] {
				ps.add(where, "redistribute accepts connected, static, ospf, kernel and local, each one time only")
			}
			if r == "ospf" && v.OSPF == nil {
				ps.add(where, "redistribute ospf: this Virtual Router has no OSPF")
			}
			seenRed[r] = true
		}
		for r := range b.RedistributeMetrics {
			if !seenRed[r] {
				ps.add(where, "a metric is given for %s routes, but these routes are not redistributed", r)
			}
		}
		refs(where, bgpopt.ScopeInstance, bgpopt.Set(b.Options))
		refs(where+" IPv4", bgpopt.ScopeInstanceAF, bgpopt.Set(b.IPv4))
		refs(where+" IPv6", bgpopt.ScopeInstanceAF, bgpopt.Set(b.IPv6))
		if id, ok := bgpopt.Set(b.Options).Int("confederation_identifier"); ok && uint32(id) == b.ASN {
			ps.add(where, "the confederation AS number must differ from the AS number of this gateway")
		}
		// The addresses of this Virtual Router's interfaces: a neighbor is
		// directly connected when one of their networks holds it.
		var own []netip.Prefix
		ifaceInVR := map[string]bool{}
		for _, in := range c.Interfaces {
			if in.VirtualRouter == v.Name {
				ifaceInVR[in.Label] = true
				own = append(own, prefixesOf(in.Addresses)...)
			}
		}
		for _, t := range c.TunnelInterfaces {
			if t.VirtualRouter == v.Name {
				ifaceInVR[t.Label()] = true
				own = append(own, prefixesOf(t.Addresses)...)
			}
		}
		for _, l := range c.Loopbacks {
			if l.VirtualRouter == v.Name {
				ifaceInVR[l.Label()] = true
			}
		}
		// The addresses of this gateway in this Virtual Router, and its
		// cluster addresses there. The routing daemon refuses a neighbor
		// at one of them, and then writes each later line of that
		// neighbor into the journal, the password line in clear (F42).
		self := map[netip.Addr]string{}
		ownAddrs := func(label string, list []string, format string) {
			for _, p := range prefixesOf(list) {
				if _, seen := self[p.Addr()]; !seen {
					self[p.Addr()] = fmt.Sprintf(format, p.Addr(), label)
				}
			}
		}
		for _, in := range c.Interfaces {
			if in.VirtualRouter == v.Name {
				ownAddrs(in.Label, in.Addresses, "%s is an address of this gateway on %s")
			}
		}
		for _, t := range c.TunnelInterfaces {
			if t.VirtualRouter == v.Name {
				ownAddrs(t.Label(), t.Addresses, "%s is an address of this gateway on %s")
			}
		}
		for _, l := range c.Loopbacks {
			if l.VirtualRouter == v.Name {
				ownAddrs(l.Label(), l.Addresses, "%s is an address of this gateway on %s")
			}
		}
		if c.ClusterAddresses != nil {
			for _, in := range c.ClusterAddresses.Interfaces {
				if ifaceInVR[in.Label] {
					ownAddrs(in.Label, in.Addresses, "%s is a cluster address on %s")
				}
			}
		}
		for _, msg := range b.Instance.Check() {
			ps.add(where, "%s", msg)
		}
		// What a neighbor and a peer group share.
		peer := func(nw string, n *BGPPeer, remoteAS uint32, kind string) {
			opt := n.Opt()
			// Whether the neighbor is in the own AS, when that is known:
			// the routing daemon refuses some settings for one or the other.
			internal := kind == "internal" || (remoteAS != 0 && remoteAS == b.ASN)
			external := kind == "external" || (remoteAS != 0 && remoteAS != b.ASN)
			if internal {
				switch {
				case n.LocalAS != 0:
					ps.add(nw, "Local AS is only for a neighbor in a different AS (eBGP)")
				case opt.Has("ttl_security_hops"):
					ps.add(nw, "TTL security is only for a neighbor in a different AS")
				case opt.Has("connected_check"):
					ps.add(nw, "Connected Check is only for a neighbor in a different AS (eBGP)")
				}
			}
			if n.Multihop < 0 || n.Multihop > 255 {
				ps.add(nw, "eBGP Multihop must be 1 to 255")
			}
			if n.Multihop > 0 && opt.Has("ttl_security_hops") {
				ps.add(nw, "set eBGP Multihop or TTL Security Hops (GTSM), not both")
			}
			if n.UpdateSource != "" && !ifaceInVR[n.UpdateSource] {
				ps.add(nw, "update source %q is not an interface of this Virtual Router", n.UpdateSource)
			}
			if a := opt.Str("update_source_address"); a != "" {
				if _, err := ParseAddr(a); err != nil {
					ps.add(nw, "the source address %q is not an IP address", a)
				} else if n.UpdateSource != "" {
					ps.add(nw, "set Update Source or Update Source Address, not both")
				}
			}
			if (n.Keepalive == 0) != (n.Hold == 0) {
				ps.add(nw, "set Keepalive and Hold Time together, or set neither of them")
			} else if n.Hold != 0 && (n.Keepalive < 1 || n.Hold < 3 || n.Hold > 65535 || n.Keepalive*3 > n.Hold) {
				ps.add(nw, "Hold Time must be 3 to 65535 seconds and at least three times Keepalive")
			}
			for _, msg := range n.Neighbor.Check() {
				ps.add(nw, "%s", msg)
			}
			if n.LocalAS != 0 && (n.LocalAS == b.ASN || (remoteAS != 0 && n.LocalAS == remoteAS)) {
				ps.add(nw, "Local AS must not be the AS number of this Virtual Router or of the neighbor")
			}
			if n.LocalAS == 0 && opt.Bool("local_as_no_prepend") {
				ps.add(nw, "a setting of Local AS is set (No Prepend or Replace AS), but Local AS is empty")
			}
			if n.Password != "" && (len(n.Password) > 80 || strings.ContainsAny(n.Password, " \t\r\n")) {
				ps.add(nw, "the password can have up to 80 characters and no spaces")
			}
			if len(n.Description) > 80 || strings.ContainsAny(n.Description, "\r\n") {
				ps.add(nw, "the description can have up to 80 characters on one line")
			}
			if len(n.OldFamilies) > 0 {
				ps.add(nw, "the address family must be ipv4 or ipv6")
			}
			refs(nw, bgpopt.ScopePeer, opt)
			for _, fam := range []string{FamilyIPv4, FamilyIPv6} {
				set := n.Family(fam)
				refs(nw+" "+fam, bgpopt.ScopePeerAF, set)
				if set.Bool("as_override") && internal {
					ps.add(nw, "AS Override is only for a neighbor in a different AS (eBGP)")
				}
				if set.Has("remove_private_as") && internal {
					ps.add(nw, "%s: private AS numbers are removed only for a neighbor in a different AS", fam)
				}
				if set.Bool("route_reflector_client") && external {
					ps.add(nw, "%s: a route reflector client must be a neighbor in the AS of this gateway", fam)
				}
			}
		}
		// A peer profile is checked where it is used: what the routing
		// daemon takes depends on the AS of this Virtual Router.
		usedProfile := map[string]bool{}
		for i := range b.Neighbors {
			name := b.Neighbors[i].Profile
			if g := c.PeerProfile(name); g != nil && !usedProfile[name] {
				usedProfile[name] = true
				peer(where+", BGP peer profile "+name, &g.BGPPeer, g.RemoteAS, g.Opt().Str("remote_as_type"))
			}
		}
		seenNb := map[string]bool{}
		for i := range b.Neighbors {
			n := &b.Neighbors[i]
			nw := where + " neighbor " + n.ID()
			a, err := ParseAddr(n.Address)
			if err != nil {
				ps.add(nw, "the address is not an IP address")
				continue
			}
			id := n.ID()
			if a.IsValid() {
				id = a.String()
			}
			if seenNb[id] {
				ps.add(nw, "this name is defined two times")
			}
			seenNb[id] = true
			g := c.PeerProfile(n.Profile)
			if n.Profile != "" && g == nil {
				ps.add(nw, "there is no BGP peer profile %q", n.Profile)
			}
			remoteAS, byKind, kind := n.RemoteAS, n.Opt().Has("remote_as_type"), n.Opt().Str("remote_as_type")
			if g != nil && remoteAS == 0 && !byKind {
				remoteAS, byKind, kind = g.RemoteAS, g.Opt().Has("remote_as_type"), g.Opt().Str("remote_as_type")
			}
			if remoteAS == 0 && !byKind {
				ps.add(nw, "set Remote AS (1 to 4294967295) or Remote AS Type")
			}
			// The routing daemon takes one AS: the profile's, when it has one.
			if g != nil && (g.RemoteAS != 0 || g.Opt().Has("remote_as_type")) &&
				((n.RemoteAS != 0 && n.RemoteAS != g.RemoteAS) || (n.Opt().Has("remote_as_type") && n.Opt().Str("remote_as_type") != g.Opt().Str("remote_as_type"))) {
				ps.add(nw, "peer profile %s gives the Remote AS. On the neighbor, leave the Remote AS empty or set it to the same value", g.Name)
			}
			if n.RemoteAS != 0 && n.Opt().Has("remote_as_type") {
				ps.add(nw, "give the AS of the neighbor as a number or by type, not both")
			}
			multihop := n.Multihop > 0 || n.UpdateSource != "" || n.Opt().Has("ttl_security_hops") || n.Opt().Has("update_source_address") || n.Opt().Has("connected_check")
			if g != nil {
				multihop = multihop || g.Multihop > 0 || g.UpdateSource != "" || g.Opt().Has("ttl_security_hops") || g.Opt().Has("connected_check")
			}
			if what, isSelf := self[a]; a.IsValid() && isSelf {
				ps.add(nw, "%s. A BGP neighbor must be a different router", what)
			} else if a.IsValid() && !multihop {
				onLink := false
				for _, p := range own {
					onLink = onLink || (p.Contains(a) && p.Addr() != a)
				}
				if !onLink {
					// Among others the Tunnel Interface without a tunnel IP (D63).
					ps.add(nw, "the neighbor is not in a network of an interface of this Virtual Router. Give an address to the interface that goes to the neighbor. For BGP, a Tunnel Interface must have a tunnel IP. If the neighbor is farther away, set multihop")
				}
			}
			if b.IsEnabled() && n.IsEnabled() && !c.BGPActive(n, FamilyIPv4) && !c.BGPActive(n, FamilyIPv6) {
				ps.add(nw, "the neighbor does not exchange IPv4 or IPv6 routes. Enable an address family")
			}
			peer(nw, &n.BGPPeer, remoteAS, kind)
		}
	}
}

// ospf checks OSPF in each Virtual Router (SPEC §6).
func (vd *validation) ospf() {
	c, ps := vd.c, &vd.ps
	seenPL, seenRM, redMaps := vd.prefixListsSeen, vd.routeMapsSeen, vd.redMaps
	// OSPF (SPEC §6).
	for _, v := range c.VirtualRouters {
		if v.OSPF == nil {
			continue
		}
		where := "Virtual Router " + v.Name + ", OSPF"
		o := v.OSPF
		// The objects the further settings name (D225).
		ospfRefs := func(at string, scope bgpopt.Scope, set bgpopt.Set) {
			for _, r := range bgpopt.Refs(scope, set) {
				switch {
				case r[0] == bgpopt.RefRouteMap && !seenRM[r[1]]:
					ps.add(at, "there is no route map %q", r[1])
				case r[0] == bgpopt.RefPrefixList && !seenPL[r[1]]:
					ps.add(at, "there is no prefix list %q", r[1])
				case r[0] == bgpopt.RefBFD && c.BFDProfile(r[1]) == nil:
					ps.add(at, "there is no BFD profile %q", r[1])
				}
			}
		}
		ospfRefs(where, bgpopt.ScopeOSPF, bgpopt.Set(o.Options))
		for _, a := range o.Areas {
			ospfRefs(where+" area "+a.Area, bgpopt.ScopeOSPFArea, bgpopt.Set(a.Options))
			if a.Type != AreaNSSA && (a.Options["nssa_translate"] != nil || a.Options["nssa_default_originate"] != nil || a.Options["nssa_suppress_fa"] != nil) {
				ps.add(where+" area "+a.Area, "the NSSA options are only for an area of the type NSSA")
			}
		}
		for _, oi := range o.Interfaces {
			ospfRefs(where+" on "+oi.Interface, bgpopt.ScopeOSPFIf, bgpopt.Set(oi.Options))
			if oi.Options["dead_minimal_hello_multiplier"] != nil && oi.Hello != 0 {
				ps.add(where+" on "+oi.Interface, "give the hello and dead intervals or the fast hello multiplier, not both")
			}
			if oi.Interface == "" {
				ps.add(where, "an interface in OSPF must have a name")
			}
		}
		if o.RouterID != "" {
			if a, err := ParseAddr(o.RouterID); err != nil || !a.Is4() {
				ps.add(where, "router ID %q must have the format of an IPv4 address, such as 10.255.0.1", o.RouterID)
			}
		}
		redMaps(where, o.Redistribute, o.RedistributeMaps, true)
		seenRed := map[string]bool{}
		for _, r := range o.Redistribute {
			if (r != "connected" && r != "static" && r != "bgp" && r != "kernel") || seenRed[r] {
				ps.add(where, "redistribute accepts connected, static, bgp and kernel, each one time only")
			}
			if r == "bgp" && v.BGP == nil {
				ps.add(where, "redistribute bgp: this Virtual Router has no BGP")
			}
			seenRed[r] = true
		}
		// The addresses of each interface of this Virtual Router.
		addrsOf := map[string][]netip.Prefix{}
		for _, in := range c.Interfaces {
			if in.VirtualRouter == v.Name {
				addrsOf[in.Label] = append([]netip.Prefix{}, prefixesOf(in.Addresses)...)
			}
		}
		for _, t := range c.TunnelInterfaces {
			if t.VirtualRouter == v.Name {
				addrsOf[t.Label()] = append([]netip.Prefix{}, prefixesOf(t.Addresses)...)
			}
		}
		for _, l := range c.Loopbacks {
			if l.VirtualRouter == v.Name {
				addrsOf[l.Label()] = append([]netip.Prefix{}, prefixesOf(l.Addresses)...)
			}
		}
		// Areas with something special about them.
		seenArea := map[string]bool{}
		for _, a := range o.Areas {
			aw := where + " area " + a.Area
			id, ok := a.ID()
			if !ok {
				ps.add(aw, "the area must be a number or a dotted number, such as 1 or 0.0.0.1")
				continue
			}
			if seenArea[id] {
				ps.add(aw, "the area is set up two times")
			}
			seenArea[id] = true
			switch a.Type {
			case AreaNormal:
				if a.NoSummary {
					ps.add(aw, "Totally stubby and Totally NSSA (no_summary) are only for an area of the Type Stub or NSSA")
				}
			case AreaStub, AreaNSSA:
				if id == "0.0.0.0" {
					ps.add(aw, "area 0 is the backbone. It cannot have the Type Stub or NSSA")
				}
			default:
				ps.add(aw, "the Type must be Normal, Stub or NSSA. In the configuration text, write stub or nssa, or no type for Normal")
			}
			// A further setting of the area, such as a filter, is a
			// reason for an entry too (D389).
			if a.Type == AreaNormal && len(a.Ranges) == 0 && len(a.Options) == 0 {
				ps.add(aw, "nothing is set for this area. A Normal area without ranges and other settings needs no entry")
			}
			used := false
			for _, oi := range o.Interfaces {
				if oid, ok := oi.AreaID(); ok && oid == id {
					used = true
				}
			}
			if !used {
				ps.add(aw, "no interface of this Virtual Router is in this area")
			}
			seenRange := map[netip.Prefix]bool{}
			for _, r := range a.Ranges {
				p, err := netip.ParsePrefix(r)
				switch {
				case err != nil:
					ps.add(aw, "range %q is not a network, such as 10.1.0.0/16", r)
				case p != p.Masked():
					ps.add(aw, "range %s has bits set after its prefix length. Did you mean %s?", r, p.Masked())
				case seenRange[p]:
					ps.add(aw, "range %s is in the list two times", r)
				default:
					seenRange[p] = true
				}
			}
		}
		seenIf := map[string]bool{}
		for _, oi := range o.Interfaces {
			iw := where + " on " + oi.Interface
			addrs, inVR := addrsOf[oi.Interface]
			if !inVR {
				ps.add(iw, "this is not an interface of this Virtual Router")
				continue
			}
			if seenIf[oi.Interface] {
				ps.add(iw, "this name is defined two times")
			}
			seenIf[oi.Interface] = true
			if _, ok := oi.AreaID(); !ok {
				ps.add(iw, "area %q must be a number or a dotted number, such as 0 or 0.0.0.0", oi.Area)
			}
			for _, f := range oi.Families {
				if f != FamilyIPv4 && f != FamilyIPv6 {
					ps.add(iw, "the address family must be ipv4 or ipv6")
				}
			}
			if oi.Has(FamilyIPv4) {
				has4 := false
				for _, a := range addrs {
					has4 = has4 || a.Addr().Is4()
				}
				if !has4 {
					ps.add(iw, "for OSPF for IPv4, the interface must have an IPv4 address. On a Tunnel Interface, this is a tunnel IP")
				}
			}
			if oi.Cost < 0 || oi.Cost > 65535 {
				ps.add(iw, "the cost must be 1 to 65535")
			}
			if oi.Network != "" && oi.Network != "point-to-point" && oi.Network != "broadcast" {
				ps.add(iw, "the network must be point-to-point or broadcast")
			}
			if (oi.Hello == 0) != (oi.Dead == 0) {
				ps.add(iw, "set the hello and the dead time together, or neither")
			} else if oi.Hello != 0 && (oi.Hello < 1 || oi.Dead > 65535 || oi.Dead < 2*oi.Hello) {
				ps.add(iw, "the dead time must be at least two times the hello time, and not more than 65535 seconds")
			}
			if oi.Key != "" && (len(oi.Key) > 64 || strings.ContainsAny(oi.Key, " \t\r\n")) {
				ps.add(iw, "the key can have up to 64 characters and no spaces")
			}
			if oi.Key == "" && (oi.KeyID != 0 || oi.Algorithm != "") {
				ps.add(iw, "a key ID or an algorithm is set, but no key")
			}
			if oi.KeyID < 0 || oi.KeyID > 255 {
				ps.add(iw, "the key ID must be 1 to 255")
			}
			if oi.Algorithm != "" && oi.Algorithm != OSPFSHA256 && oi.Algorithm != OSPFMD5 {
				ps.add(iw, "the algorithm must be hmac-sha-256 or md5")
			}
			if oi.Algorithm == OSPFMD5 && len(oi.Key) > 16 {
				ps.add(iw, "with md5, the key can have up to 16 characters")
			}
		}
	}
}

// vpnConnections checks the VPN Connections.
func (vd *validation) vpnConnections() {
	c, ps := vd.c, &vd.ps
	outside, tunnels := vd.outside, vd.tunnels
	// VPN Connections.
	names := map[string]bool{}
	usedTunnel := map[string]string{}
	type endpoints struct{ out, local, peer, lid, pid string }
	seen := map[endpoints]string{}
	for i := range c.VPNConnections {
		v := &c.VPNConnections[i]
		where := "VPN Connection " + v.Name
		if !reName.MatchString(v.Name) {
			ps.add(where, "the name must start with a letter or digit. It can have letters, digits, dots, dashes and underscores")
		}
		if names[v.Name] {
			ps.add(where, "this name is defined two times")
		}
		names[v.Name] = true

		// Local end: the Local Address is exactly one address of the
		// chosen Outside interface (D104).
		oaddrs, ok := outside[v.OutsideInterface]
		local, lerr := ParseAddr(v.LocalAddress)
		switch {
		case v.unplaced:
			// This gateway has no end of its own for the VPN Connection
			// yet: it is not applied here, and that is no fault (D164).
		case !ok:
			ps.add(where, "Outside interface %q does not exist", v.OutsideInterface)
		case lerr != nil:
			ps.add(where, "local address %q is not an IP address", v.LocalAddress)
		default:
			found := false
			for _, p := range oaddrs {
				found = found || p.Addr() == local
			}
			// Or a cluster address of it: a Failover tunnel (D248).
			found = found || c.Failover(v)
			if !found {
				ps.add(where, "local address %s is not an address of %s", local, v.OutsideInterface)
			}
		}
		// Peer: one to four addresses (D300), each an IP address of the
		// Local Address's family, or a host name, which vgwd resolves to an
		// address of that family (D83). Each may be given as the name of an
		// address object. The first is where the gateway starts the
		// negotiation; the peer may start it from any of them.
		type peerEnd struct {
			text string // the address as written, or the host name in lower case
			ok   bool
		}
		var peers []peerEnd
		dupPeer := map[string]bool{}
		switch n := len(v.PeerAddresses); {
		case n == 0:
			ps.add(where, "there is no peer address")
		case n > MaxPeerAddresses:
			ps.add(where, "a peer can have up to %d addresses", MaxPeerAddresses)
		case n > 1 && v.PeerID.Value == "":
			// The address a peer comes from does not say who it is: with
			// one address it stands for the peer's ID, with several it
			// cannot.
			ps.add(where, "a peer with more than one address must have a peer ID")
		}
		for _, name := range v.PeerAddresses {
			peerValue := c.Peer(name)
			peer, perr := ParseAddr(peerValue)
			peerName := perr != nil && IsHostName(peerValue)
			switch {
			case perr != nil && !peerName && c.Address(name) != nil:
				ps.add(where, "the address object %s is a network (%s). A peer address must be one address or a host name", name, peerValue)
			case perr != nil && !peerName:
				ps.add(where, "peer address %q is not an IP address, a host name or an address object", name)
			case perr == nil && lerr == nil && peer.Is4() != local.Is4():
				ps.add(where, "the peer address %s is %s, but the local address is %s. The two addresses must be of the same family",
					peer, famName(peer.Is4()), famName(local.Is4()))
			}
			e := peerEnd{text: lower(peerValue), ok: perr == nil || peerName}
			if perr == nil {
				e.text = peer.String()
			}
			if e.ok && dupPeer[e.text] {
				ps.add(where, "the peer address %s is given two times", peerValue)
			}
			dupPeer[e.text] = true
			peers = append(peers, e)
		}

		ike := c.IKE(v.IKEProfile)
		if ike == nil {
			ps.add(where, "IKE Crypto Profile %q does not exist", v.IKEProfile)
		}
		if c.IPsec(v.IPsecProfile) == nil {
			ps.add(where, "IPSec Crypto Profile %q does not exist", v.IPsecProfile)
		}

		// Authentication (D301): both sides by pre-shared key, one key or
		// one for each direction, or both by certificate. Whether the named
		// certificates exist is checked against the PKI by vgwd.
		lm, pm := v.Auth.Local.Method, v.Auth.Peer.Method
		switch {
		case (lm != "psk" && lm != "certificate") || (pm != "psk" && pm != "certificate"):
			ps.add(where, "the authentication method on each side must be psk or certificate")
		case lm != pm:
			ps.add(where, "the two sides must use the same authentication method: pre-shared keys or certificates")
		}
		if lm == "psk" || pm == "psk" {
			if len(v.Auth.PSK) < 8 {
				ps.add(where, "the pre-shared key must have at least 8 characters")
			}
			// That the two are not the same is looked at where they are typed
			// (SameTypedSecrets): said here, it would tell who types one
			// whether it is the other, which is stored.
			if k := v.Auth.PeerPSK; k != "" {
				if len(k) < 8 {
					ps.add(where, "the pre-shared key that the peer sends must have at least 8 characters")
				}
				if ike != nil && ike.Version != 2 {
					ps.add(where, "a pre-shared key for each direction is possible only with an IKE Crypto Profile of IKEv2 only. IKEv1 has one key for the two directions")
				}
			}
		} else if v.Auth.PSK != "" || v.Auth.PeerPSK != "" {
			ps.add(where, "a pre-shared key is set but neither side uses one")
		}
		// Which certificate is this gateway's own is asked only where the
		// gateway has an end of the VPN Connection.
		if lm == "certificate" && v.Auth.Local.Cert == "" && !v.unplaced {
			ps.add(where, "for local authentication by certificate, give the name of the certificate of this gateway")
		}
		if pm == "certificate" && v.Auth.Peer.CA == "" && v.Auth.Peer.Cert == "" {
			ps.add(where, "for peer authentication by certificate, give a trusted CA or the certificate of the peer")
		}
		// Every object of the PKI has a name of this form (model.CheckName):
		// one of another form names nothing, and is refused here rather
		// than when the IKE daemon's file is written (S2, D296).
		for _, n := range []struct{ what, name string }{
			{"the certificate of this gateway", v.Auth.Local.Cert},
			{"the trusted CA", v.Auth.Peer.CA},
			{"the peer's certificate", v.Auth.Peer.Cert},
		} {
			if n.name == "" {
				continue
			}
			if msg := model.CheckName(n.name); msg != "" {
				ps.add(where, "%s %q is not the name of a certificate: a name %s", n.what, n.name, msg)
			}
		}

		// Tunnel Interface: exists, and is used by one VPN Connection.
		t := tunnels[v.TunnelInterface]
		if t == nil {
			ps.add(where, "Tunnel Interface %q does not exist", v.TunnelInterface)
		} else if other, dup := usedTunnel[v.TunnelInterface]; dup {
			ps.add(where, "Tunnel Interface %s is already used by VPN Connection %s", v.TunnelInterface, other)
		} else {
			usedTunnel[v.TunnelInterface] = v.Name
		}

		// Proxy IDs (D105).
		fam := v.Family()
		if fam != FamilyIPv4 && fam != FamilyIPv6 && fam != FamilyBoth {
			ps.add(where, "the proxy ID address family must be ipv4, ipv6 or both")
		}
		for _, sl := range []struct {
			side string
			list []string
		}{{"local", v.ProxyIDLocal}, {"remote", v.ProxyIDRemote}} {
			side := sl.side
			for i, s := range c.Proxies(sl.list) {
				p, err := netip.ParsePrefix(s)
				if a := c.Address(sl.list[i]); err != nil && a != nil {
					ps.add(where, "%s proxy ID: the address object %s is a host name (%s). A proxy ID must be a network or one address", side, a.Name, a.Value)
					continue
				}
				if err != nil {
					ps.add(where, "%s proxy ID %q is not a network (such as 10.0.0.0/8) or an address object", side, s)
					continue
				}
				if (p.Addr().Is4() && fam == FamilyIPv6) || (!p.Addr().Is4() && fam == FamilyIPv4) {
					ps.add(where, "%s proxy ID %s does not match the proxy ID address family %s", side, s, fam)
				}
			}
		}
		switch v.Negotiation {
		case "", model_NegInitiate, model_NegOnDemand, model_NegWait:
		default:
			ps.add(where, "the negotiation must be initiate, on_demand or wait")
		}

		// Two different VPN Connections with the same ends cannot be told
		// apart by charon when the peer initiates (D99), whichever of its
		// addresses it comes from (D300).
		if v.IsEnabled() && lerr == nil {
			lid, pid := v.LocalID.Value, v.PeerID.Value
			if lid == "" {
				lid = local.String()
			}
			for _, p := range peers {
				if !p.ok {
					continue
				}
				id := pid
				if id == "" {
					id = p.text
				}
				k := endpoints{v.OutsideInterface, local.String(), p.text, lower(lid), lower(id)}
				if other, dup := seen[k]; dup && other != v.Name {
					ps.add(where, "this connection has the same Outside interface, local address, peer address and IDs as VPN Connection %s. "+
						"Give one of them a different address or ID", other)
				}
				seen[k] = v.Name
			}
		}
	}
}

func prefixesOf(list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func famName(v4 bool) string {
	if v4 {
		return "IPv4"
	}
	return "IPv6"
}

// The negotiation modes, as in the copied model.
const (
	model_NegInitiate = "initiate"
	model_NegOnDemand = "on_demand"
	model_NegWait     = "wait"
)

// ValidateAll checks the configuration as every gateway that has a section
// in it sees it, and the file as a whole. For a configuration without
// sections, or with one, it is Validate. A problem that another gateway
// would have is told with that gateway's name; one that this gateway has
// as well, word for word (a fault in something both share, such as a
// crypto profile), is told once, without a name (D339).
func (c *Config) ValidateAll() []Problem {
	ps := c.Validate()
	if c.origin == nil {
		return ps
	}
	own := map[Problem]bool{}
	for _, p := range ps {
		own[p] = true
	}
	ps = append(ps, c.origin.misplaced()...)
	whole := c.origin.with(c.gateway, c.gatewayName, c)
	for _, g := range whole.Gateways {
		if g.UUID == c.gateway {
			continue
		}
		for _, p := range whole.View(g.UUID, g.Name).Validate() {
			if own[p] {
				continue
			}
			ps = append(ps, Problem{Where: "Gateway " + g.label() + ", " + p.Where, Text: p.Text})
		}
	}
	// The two ends of one VPN Connection on two gateways must not give the
	// same identity: the peer could not tell its two tunnels apart (D109).
	// A Failover tunnel (D248) is the exception: it is one tunnel, on the
	// cluster address, from whichever member holds it, so both members
	// give the same address and the same identity.
	onCluster := func(own GatewayVPN) bool {
		return c.Failover(&VPNConnection{OutsideInterface: own.OutsideInterface, LocalAddress: own.LocalAddress})
	}
	for _, v := range whole.VPNConnections {
		said := map[string]string{}
		var ends []GatewayVPN
		failover := false
		for _, g := range whole.Gateways {
			for _, own := range g.VPNConnections {
				if own.Name == v.Name && (own.OutsideInterface != "" || own.LocalAddress != "") {
					ends = append(ends, own)
					failover = failover || onCluster(own)
				}
			}
		}
		if failover {
			for _, e := range ends[1:] {
				if e.OutsideInterface != ends[0].OutsideInterface || e.LocalAddress != ends[0].LocalAddress || e.LocalID != ends[0].LocalID || e.LocalCert != ends[0].LocalCert {
					ps = append(ps, Problem{Where: "VPN Connection " + v.Name, Text: "a tunnel on a cluster address must be the same on the two members. It must have the same Outside interface, Local Address, Local ID and certificate"})
					break
				}
			}
			continue
		}
		for _, g := range whole.Gateways {
			for _, own := range g.VPNConnections {
				if own.Name != v.Name {
					continue
				}
				id := own.LocalID.Value
				if id == "" {
					id = own.LocalAddress
				}
				if id == "" {
					continue
				}
				if other, dup := said[lower(id)]; dup {
					ps = append(ps, Problem{Where: "VPN Connection " + v.Name, Text: fmt.Sprintf(
						"gateways %s and %s both give the local ID %s. Give one of them a different Local ID", other, g.label(), id)})
				}
				said[lower(id)] = g.label()
			}
		}
	}
	return ps
}

// misplaced finds what is written in the wrong part of the file: a
// gateway's own value in the common part, where it would be dropped, or a
// section entry for something the common part does not have.
var (
	reMemberUUID = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	reMemberName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

func (s *Shared) misplaced() []Problem {
	var ps problems
	const where = "must be in the section of a gateway, under \"gateways\", not in the common part"
	labels, vrs, vpns := map[string]bool{}, map[string]bool{}, map[string]bool{}
	tunnels, loops := map[uint32]bool{}, map[uint32]bool{}
	for _, in := range s.Interfaces {
		labels[in.Label] = true
		if len(in.Addresses)+len(in.Gateways) > 0 || in.MTU != 0 {
			ps.add("Interface "+in.Label, "its addresses, gateways and MTU %s", where)
		}
	}
	for _, v := range s.VirtualRouters {
		vrs[v.Name] = true
		if len(v.StaticRoutes)+len(v.NAT) > 0 || v.BGP != nil || v.OSPF != nil {
			ps.add("Virtual Router "+v.Name, "its static routes, BGP and OSPF %s", where)
		}
	}
	for _, t := range s.TunnelInterfaces {
		tunnels[t.ID] = true
		if len(t.Addresses) > 0 {
			ps.add("Tunnel Interface "+t.Label(), "its addresses %s", where)
		}
	}
	for _, l := range s.Loopbacks {
		loops[l.ID] = true
		if len(l.Addresses) > 0 {
			ps.add("Loopback "+l.Label(), "its addresses %s", where)
		}
	}
	for _, v := range s.VPNConnections {
		vpns[v.Name] = true
		if v.OutsideInterface != "" || v.LocalAddress != "" || v.LocalID != (model.ID{}) || v.Auth.Local.Cert != "" {
			ps.add("VPN Connection "+v.Name, "its Outside Interface, Local Address, Local ID and certificate %s", where)
		}
		for _, n := range v.NAT {
			if n.Type == NATPort {
				ps.add("VPN Connection "+v.Name+", NAT rule "+n.Name, "a rule that hides a network behind one address names an address of one gateway. Thus it %s", where)
			}
		}
	}
	for _, g := range s.Gateways {
		w := "Gateway " + g.label()
		// A member is known by its UUID and shown by its host name; both
		// reach the logs and the other member (S2, D296).
		if !reMemberUUID.MatchString(g.UUID) {
			ps.add("Gateway", "the identity %q of a gateway is not a UUID", g.UUID)
		}
		if g.Name != "" && !reMemberName.MatchString(g.Name) {
			ps.add("Gateway "+g.UUID, "the name %q is not a host name: letters, digits, - and ., up to 253", g.Name)
		}
		for _, in := range g.Interfaces {
			if !labels[in.Label] {
				ps.add(w, "its section has interface %s, which the configuration does not have", in.Label)
			}
		}
		for _, v := range g.VirtualRouters {
			if !vrs[v.Name] {
				ps.add(w, "its section has Virtual Router %s, which the configuration does not have", v.Name)
			}
		}
		for _, t := range g.TunnelInterfaces {
			if !tunnels[t.ID] {
				ps.add(w, "its section has Tunnel Interface %s, which the configuration does not have", t.Label())
			}
		}
		for _, l := range g.Loopbacks {
			if !loops[l.ID] {
				ps.add(w, "its section has loopback %s, which the configuration does not have", l.Label())
			}
		}
		for _, v := range g.VPNConnections {
			if !vpns[v.Name] {
				ps.add(w, "its section has VPN Connection %s, which the configuration does not have", v.Name)
			}
			for _, n := range v.NAT {
				if n.Type != NATPort {
					ps.add(w+", VPN Connection "+v.Name+", NAT rule "+n.Name, "a rule that maps a network to a network of the same size is the same on every gateway. Put it in the common part")
				}
			}
		}
	}
	return ps
}
