// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package frrrender writes the routing daemon's configuration from the
// gateway's configuration (SPEC §2, §6): FRR owns every route the product
// configures. It is a pure function; applying the text is the platform
// layer's work (SPEC §2.1 rule 3).
//
// Static routes, the Outside interfaces' gateways, BGP, OSPF, BFD, prefix
// lists and route maps are rendered.
package frrrender

import (
	"fmt"
	"net/netip"
	"roswell-vpn-gateway/internal/bgpopt"
	"sort"
	"strings"

	"roswell-vpn-gateway/internal/config"
)

// Header is the first line of the generated file.
const Header = "! Written by the Roswell VPN Gateway. Do not edit: it is replaced at every commit."

// Names gives the renderer the operating system's names, which the
// configuration never holds.
type Names struct {
	// Instance is the routing daemon's name for a routing instance, by
	// label: an Outside interface label or a Virtual Router name.
	Instance func(label string) string
	// Device is the device behind an interface label or a Tunnel
	// Interface label; empty when the interface produces no device
	// (an unused Tunnel Interface, D101).
	Device func(label string) string
}

// Render returns the configuration text and, in words, the routes that are
// kept in the configuration but not applied.
func Render(c *config.Config, n Names) (text string, skipped []string) {
	blocks := map[string][]string{}

	// Each Outside interface: its gateways are the default routes of its
	// outside routing instance.
	for _, in := range c.Interfaces {
		ref, ok := config.ParseInterface(in.Label)
		if !ok || !ref.Outside {
			continue
		}
		inst := n.Instance(ref.Parent())
		for _, g := range in.Gateways {
			gw, err := config.ParseAddr(g)
			if err != nil {
				continue
			}
			line := fmt.Sprintf(" ipv6 route ::/0 %s %s", gw, n.Device(in.Label))
			if gw.Is4() {
				line = fmt.Sprintf(" ip route 0.0.0.0/0 %s %s", gw, n.Device(in.Label))
			}
			blocks[inst] = append(blocks[inst], line)
		}
	}

	for _, v := range c.VirtualRouters {
		for _, r := range v.StaticRoutes {
			dst, err := netip.ParsePrefix(r.Destination)
			if err != nil {
				continue
			}
			dst = dst.Masked()
			kw := "ipv6 route"
			if dst.Addr().Is4() {
				kw = "ip route"
			}
			// The route's metric is its preference among routes to the
			// same destination: the routing daemon calls that distance.
			// Validation refuses a number above 255 (D389); the cut
			// below is for a running configuration of before.
			distance := r.Metric
			if distance == 0 {
				distance = 10
			}
			if distance > 255 {
				distance = 255
			}
			var hop string
			switch r.NextHop {
			case config.NextHopDiscard:
				hop = "blackhole"
			default:
				dev := n.Device(r.Interface)
				if dev == "" {
					skipped = append(skipped, fmt.Sprintf("route %s in %s not applied: %s is unused", r.Destination, v.Name, r.Interface))
					continue
				}
				hop = dev
				if r.NextHop == config.NextHopIP {
					gw, err := config.ParseAddr(r.Gateway)
					if err != nil {
						continue
					}
					hop = gw.String() + " " + dev
				}
			}
			blocks[n.Instance(v.Name)] = append(blocks[n.Instance(v.Name)], fmt.Sprintf(" %s %s %s %d", kw, dst, hop, distance))
		}
	}

	// BGP, one instance per Virtual Router.
	var routers []string
	for _, v := range c.VirtualRouters {
		if !v.BGP.IsEnabled() || v.BGP.ASN == 0 {
			continue
		}
		var r strings.Builder
		g := v.BGP
		fmt.Fprintf(&r, "router bgp %d vrf %s\n", g.ASN, n.Instance(v.Name))
		if g.RouterID != "" {
			fmt.Fprintf(&r, " bgp router-id %s\n", g.RouterID)
		}
		opt := bgpopt.Set(g.Options)
		// A neighbor is active only in the families named for it, and
		// routes are exchanged without a route map until the admin asks
		// for one to be needed (D146, D148, D211).
		r.WriteString(" no bgp default ipv4-unicast\n")
		if !opt.Bool("ebgp_requires_policy") {
			r.WriteString(" no bgp ebgp-requires-policy\n")
		}
		// Timers, graceful restart and the choice of the best path (D208).
		if g.Hold > 0 {
			fmt.Fprintf(&r, " timers bgp %d %d\n", g.Keepalive, g.Hold)
		}
		switch g.GracefulRestart {
		case bgpopt.GRFull:
			r.WriteString(" bgp graceful-restart\n")
		case bgpopt.GROff:
			r.WriteString(" bgp graceful-restart-disable\n")
		}
		if g.RestartTime > 0 {
			fmt.Fprintf(&r, " bgp graceful-restart restart-time %d\n", g.RestartTime)
		}
		if g.StalePathTime > 0 {
			fmt.Fprintf(&r, " bgp graceful-restart stalepath-time %d\n", g.StalePathTime)
		}
		if g.LocalPreference > 0 {
			fmt.Fprintf(&r, " bgp default local-preference %d\n", g.LocalPreference)
		}
		if g.AlwaysCompareMED {
			r.WriteString(" bgp always-compare-med\n")
		}
		if g.DeterministicMED {
			r.WriteString(" bgp deterministic-med\n")
		}
		_, ownPaths4 := g.Family(config.FamilyIPv4).Int("maximum_paths")
		_, ownPaths6 := g.Family(config.FamilyIPv6).Int("maximum_paths")
		if (g.MaxPaths > 1 || ownPaths4 || ownPaths6) && !opt.Has("multipath_relax") {
			// Equal routes through neighbors in different ASes count as equal.
			r.WriteString(" bgp bestpath as-path multipath-relax\n")
		}
		// Every further setting of the instance (D211).
		named := func(family string) func(kind, value string) string {
			return func(kind, value string) string {
				switch kind {
				case bgpopt.RefRouteMap:
					return MapName(value, family)
				case bgpopt.RefVR:
					return n.Instance(value)
				}
				return value
			}
		}
		for _, line := range bgpopt.Render(bgpopt.ScopeInstance, opt, named("")) {
			if line != "no bgp ebgp-requires-policy" && line != "bgp ebgp-requires-policy" {
				r.WriteString(" " + line + "\n")
			}
		}
		fam := map[bool][]string{}
		// peer writes what a neighbor and a peer group share. id is the
		// address, or the name of the peer profile.
		// asFromProfile: the AS comes from the neighbor's peer profile, and
		// the routing daemon refuses a member that gives one as well.
		peer := func(id string, p *config.BGPPeer, what string, asFromProfile bool) bool {
			src := ""
			if p.UpdateSource != "" {
				if src = n.Device(p.UpdateSource); src == "" {
					skipped = append(skipped, fmt.Sprintf("BGP %s in %s not applied: %s is unused", what, v.Name, p.UpdateSource))
					return false
				}
			}
			po := p.Opt()
			line := func(format string, a ...any) { fmt.Fprintf(&r, " neighbor %s %s\n", id, fmt.Sprintf(format, a...)) }
			switch {
			case asFromProfile:
			case p.RemoteAS != 0:
				line("remote-as %d", p.RemoteAS)
			case po.Has("remote_as_type"):
				line("remote-as %s", po.Str("remote_as_type"))
			}
			if p.Description != "" {
				line("description %s", p.Description)
			}
			if !p.IsEnabled() {
				if m := po.Str("shutdown_message"); m != "" {
					line("shutdown message %s", m)
				} else {
					line("shutdown")
				}
			}
			if p.BFD {
				line("bfd")
			}
			if p.Password != "" {
				line("password %s", p.Password)
			}
			if p.Multihop > 0 && p.RemoteAS != g.ASN && po.Str("remote_as_type") != "internal" {
				line("ebgp-multihop %d", p.Multihop)
			}
			if src != "" {
				line("update-source %s", src)
			}
			if p.Hold > 0 {
				line("timers %d %d", p.Keepalive, p.Hold)
			}
			if p.ConnectRetry > 0 {
				line("timers connect %d", p.ConnectRetry)
			}
			if p.AdvertisementInterval > 0 {
				line("advertisement-interval %d", p.AdvertisementInterval)
			}
			if p.Passive {
				line("passive")
			}
			switch p.GracefulRestart {
			case bgpopt.GRFull:
				line("graceful-restart")
			case bgpopt.GRHelper:
				line("graceful-restart-helper")
			case bgpopt.GROff:
				line("graceful-restart-disable")
			}
			if p.LocalAS != 0 {
				more := ""
				if po.Bool("local_as_no_prepend") {
					more = " no-prepend"
					if po.Bool("local_as_replace_as") {
						more += " replace-as"
						if po.Bool("local_as_dual_as") {
							more += " dual-as"
						}
					}
				}
				line("local-as %d%s", p.LocalAS, more)
			}
			for _, l := range bgpopt.Render(bgpopt.ScopePeer, po, named("")) {
				r.WriteString(" " + bgpopt.PeerLine(id, l) + "\n")
			}
			for _, f := range []string{config.FamilyIPv4, config.FamilyIPv6} {
				set := p.Family(f)
				if len(set) == 0 {
					continue
				}
				v4 := f == config.FamilyIPv4
				lines := bgpopt.Render(bgpopt.ScopePeerAF, set, named(f))
				// Keep what the neighbor sent before the route map, so
				// that the routes it refused can be shown (D155).
				if set.Has("route_map_in") && !set.Bool("soft_reconfiguration_inbound") {
					lines = append(lines, "soft-reconfiguration inbound")
				}
				for _, l := range lines {
					fam[v4] = append(fam[v4], "  "+bgpopt.PeerLine(id, l))
				}
			}
			return true
		}
		// A peer profile is a peer group in every instance that uses it.
		groupOK := map[string]bool{}
		for i := range g.Neighbors {
			name := g.Neighbors[i].Profile
			pg := c.PeerProfile(name)
			if _, done := groupOK[name]; done || pg == nil {
				continue
			}
			fmt.Fprintf(&r, " neighbor %s peer-group\n", pg.Name)
			groupOK[name] = peer(pg.Name, &pg.BGPPeer, "peer profile "+pg.Name, false)
		}
		for i := range g.Neighbors {
			nb := &g.Neighbors[i]
			a, err := config.ParseAddr(nb.Address)
			if err != nil {
				continue
			}
			id := a.String()
			if nb.Profile != "" {
				if !groupOK[nb.Profile] {
					skipped = append(skipped, fmt.Sprintf("BGP neighbor %s in %s not applied: its peer profile %s is not applied", nb.ID(), v.Name, nb.Profile))
					continue
				}
				fmt.Fprintf(&r, " neighbor %s peer-group %s\n", id, nb.Profile)
			}
			fromProfile := false
			if pg := c.PeerProfile(nb.Profile); pg != nil {
				fromProfile = pg.RemoteAS != 0 || pg.Opt().Has("remote_as_type")
			}
			if !peer(id, &nb.BGPPeer, "neighbor "+nb.ID(), fromProfile) {
				continue
			}
		}
		for _, v4 := range []bool{true, false} {
			f := famName(v4)
			var lines []string
			for _, nw := range g.Networks {
				if p, err := netip.ParsePrefix(nw.Prefix); err == nil && p.Addr().Is4() == v4 && !nw.Disabled {
					lines = append(lines, strings.TrimRight(fmt.Sprintf("  network %s %s", p.Masked(), bgpopt.NetworkLine(nw.Options, named(f), v4)), " "))
				}
			}
			for _, ag := range g.Aggregates {
				if p, err := netip.ParsePrefix(ag.Prefix); err == nil && p.Addr().Is4() == v4 && !ag.Disabled {
					lines = append(lines, strings.TrimRight(fmt.Sprintf("  aggregate-address %s %s", p.Masked(), bgpopt.AggregateLine(ag.Options, named(f))), " "))
				}
			}
			red := append([]string(nil), g.Redistribute...)
			sort.Strings(red)
			for _, what := range red {
				line := "  redistribute " + what
				if what == "ospf" && !v4 {
					line = "  redistribute ospf6"
				}
				if m, ok := g.RedistributeMetrics[what]; ok {
					line += fmt.Sprintf(" metric %d", m)
				}
				if m := g.RedistributeMaps[what]; m != "" {
					line += " route-map " + MapName(m, f)
				}
				lines = append(lines, line)
			}
			lines = append(lines, fam[v4]...)
			set := g.Family(f)
			for _, l := range bgpopt.Render(bgpopt.ScopeInstanceAF, set, named(f)) {
				lines = append(lines, "  "+l)
			}
			if len(lines) == 0 {
				continue
			}
			if _, own := set.Int("maximum_paths"); g.MaxPaths > 1 && !own {
				lines = append(lines, fmt.Sprintf("  maximum-paths %d", g.MaxPaths))
			}
			name := "ipv6"
			if v4 {
				name = "ipv4"
			}
			fmt.Fprintf(&r, " address-family %s unicast\n%s\n exit-address-family\n", name, strings.Join(lines, "\n"))
		}
		r.WriteString("exit\n!\n")
		routers = append(routers, r.String())
	}

	// OSPF: OSPFv2 and OSPFv3, set per interface, one instance of each
	// per Virtual Router.
	var chains, ifaces []string
	for _, v := range c.VirtualRouters {
		o := v.OSPF
		if !o.IsEnabled() {
			continue
		}
		used := map[string]bool{}
		ospfName := func(family string) func(kind, value string) string {
			return func(kind, value string) string {
				if kind == bgpopt.RefRouteMap {
					return MapName(value, family)
				}
				return value
			}
		}
		for _, oi := range o.Interfaces {
			dev := n.Device(oi.Interface)
			if dev == "" {
				skipped = append(skipped, fmt.Sprintf("OSPF on %s in %s not applied: %s is unused", oi.Interface, v.Name, oi.Interface))
				continue
			}
			area, ok := oi.AreaID()
			if !ok {
				continue
			}
			network := oi.Network
			if network == "" && strings.HasPrefix(oi.Interface, "TUN-") {
				network = "point-to-point"
			}
			chain := ""
			if oi.Key != "" {
				// One key chain per interface, named after the device.
				chain = "ospf-" + dev
				id, alg := oi.KeyID, oi.Algorithm
				if id == 0 {
					id = 1
				}
				if alg == "" {
					alg = config.OSPFSHA256
				}
				chains = append(chains, fmt.Sprintf("key chain %s\n key %d\n  key-string %s\n  cryptographic-algorithm %s\n exit\nexit\n!\n", chain, id, oi.Key, alg))
			}
			var l []string
			for _, fam := range []string{config.FamilyIPv4, config.FamilyIPv6} {
				if !oi.Has(fam) {
					continue
				}
				used[fam] = true
				kw := "ip ospf"
				if fam == config.FamilyIPv6 {
					kw = "ipv6 ospf6"
				}
				l = append(l, fmt.Sprintf(" %s area %s", kw, area))
				if oi.Cost > 0 {
					l = append(l, fmt.Sprintf(" %s cost %d", kw, oi.Cost))
				}
				if network != "" && !strings.HasPrefix(oi.Interface, "LO-") {
					l = append(l, fmt.Sprintf(" %s network %s", kw, network))
				}
				// The two ends of a tunnel rarely agree on its packet
				// size, and OSPF refuses a neighbor over that alone
				// (lab, D147). On a tunnel the check is switched off.
				ifopt := bgpopt.Set(oi.Options)
				if strings.HasPrefix(oi.Interface, "TUN-") && !ifopt.Has("mtu_ignore") {
					l = append(l, fmt.Sprintf(" %s mtu-ignore", kw))
				}
				// The interface's own word (D389). With the instance's
				// "Passive by Default", an active interface needs the
				// routing daemon's "no". OSPFv3 has no such default in the
				// routing daemon: there, an interface with no word of its
				// own gets the line itself (D393), so that the two
				// versions of OSPF do the same on one interface.
				switch {
				case oi.Passive == nil:
					if fam == config.FamilyIPv6 && bgpopt.Set(o.Options).Bool("passive_default") {
						l = append(l, " ipv6 ospf6 passive")
					}
				case *oi.Passive:
					l = append(l, fmt.Sprintf(" %s passive", kw))
				case fam == config.FamilyIPv4 && bgpopt.Set(o.Options).Bool("passive_default"):
					l = append(l, " no ip ospf passive")
				}
				if oi.Hello > 0 {
					l = append(l, fmt.Sprintf(" %s hello-interval %d", kw, oi.Hello), fmt.Sprintf(" %s dead-interval %d", kw, oi.Dead))
				}
				if oi.BFD {
					l = append(l, fmt.Sprintf(" %s bfd", kw))
				}
				if chain != "" && fam == config.FamilyIPv4 {
					l = append(l, " ip ospf authentication key-chain "+chain)
				} else if chain != "" {
					l = append(l, " ipv6 ospf6 authentication keychain "+chain)
				}
				// Every further setting of the interface (D225).
				more := bgpopt.Render(bgpopt.ScopeOSPFIf, ifopt, ospfName(fam))
				if fam == config.FamilyIPv6 {
					more = bgpopt.Render6(bgpopt.ScopeOSPFIf, ifopt, ospfName(fam))
				}
				for _, line := range more {
					if rest, no := strings.CutPrefix(line, "no "); no {
						l = append(l, fmt.Sprintf(" no %s %s", kw, rest))
					} else {
						l = append(l, fmt.Sprintf(" %s %s", kw, line))
					}
				}
			}
			ifaces = append(ifaces, fmt.Sprintf("interface %s\n%s\nexit\n!\n", dev, strings.Join(l, "\n")))
		}
		red := append([]string(nil), o.Redistribute...)
		sort.Strings(red)
		for _, fam := range []string{config.FamilyIPv4, config.FamilyIPv6} {
			if !used[fam] {
				continue
			}
			var r strings.Builder
			if fam == config.FamilyIPv4 {
				fmt.Fprintf(&r, "router ospf vrf %s\n", n.Instance(v.Name))
				if o.RouterID != "" {
					fmt.Fprintf(&r, " ospf router-id %s\n", o.RouterID)
				}
			} else {
				fmt.Fprintf(&r, "router ospf6 vrf %s\n", n.Instance(v.Name))
				if o.RouterID != "" {
					fmt.Fprintf(&r, " ospf6 router-id %s\n", o.RouterID)
				}
			}
			// What is special about an area: its kind, and the networks it
			// is summarised as towards the other areas.
			for _, a := range o.Areas {
				id, ok := a.ID()
				if !ok {
					continue
				}
				aopt := bgpopt.Set(a.Options)
				if a.Type == config.AreaStub || a.Type == config.AreaNSSA {
					line := fmt.Sprintf(" area %s %s", id, a.Type)
					if a.Type == config.AreaNSSA {
						if t := aopt.Str("nssa_translate"); t != "" && fam == config.FamilyIPv4 {
							line += " " + t
						}
						if aopt.Bool("nssa_default_originate") {
							line += " default-information-originate"
						}
					}
					if a.NoSummary {
						line += " no-summary"
					}
					if a.Type == config.AreaNSSA && aopt.Bool("nssa_suppress_fa") && fam == config.FamilyIPv4 {
						line += " suppress-fa"
					}
					r.WriteString(line + "\n")
				}
				amore := bgpopt.Render(bgpopt.ScopeOSPFArea, aopt, ospfName(fam))
				if fam == config.FamilyIPv6 {
					amore = bgpopt.Render6(bgpopt.ScopeOSPFArea, aopt, ospfName(fam))
				}
				for _, line := range amore {
					fmt.Fprintf(&r, " area %s %s\n", id, line)
				}
				for _, rg := range a.Ranges {
					if p, err := netip.ParsePrefix(rg); err == nil && p.Addr().Is4() == (fam == config.FamilyIPv4) {
						fmt.Fprintf(&r, " area %s range %s\n", id, p.Masked())
					}
				}
			}
			for _, what := range red {
				if m := o.RedistributeMaps[what]; m != "" {
					fmt.Fprintf(&r, " redistribute %s route-map %s\n", what, MapName(m, fam))
					continue
				}
				fmt.Fprintf(&r, " redistribute %s\n", what)
			}
			// Every further setting of the instance (D225).
			imore := bgpopt.Render(bgpopt.ScopeOSPF, bgpopt.Set(o.Options), ospfName(fam))
			if fam == config.FamilyIPv6 {
				imore = bgpopt.Render6(bgpopt.ScopeOSPF, bgpopt.Set(o.Options), ospfName(fam))
			}
			for _, line := range imore {
				r.WriteString(" " + line + "\n")
			}
			r.WriteString("exit\n!\n")
			routers = append(routers, r.String())
		}
	}

	var b strings.Builder
	b.WriteString(Header + "\n")
	b.WriteString("frr defaults traditional\nlog syslog informational\nservice integrated-vtysh-config\n!\n")
	names := make([]string, 0, len(blocks))
	for name := range blocks {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		lines := blocks[name]
		sort.Strings(lines)
		fmt.Fprintf(&b, "vrf %s\n%s\nexit-vrf\n!\n", name, strings.Join(lines, "\n"))
	}
	// BFD profiles (D214), while anything uses BFD: without it the BFD
	// daemon does not run and would not take them.
	var bfd []string
	// The configuration's own profiles, and of the built-in ones those
	// that something names.
	bfdProfiles := append([]config.BFDProfile(nil), c.BFDProfiles...)
	named := map[string]bool{}
	nameBFD := func(p *config.BGPPeer) {
		if name := p.Opt().Str("bfd_profile"); name != "" {
			named[name] = true
		}
	}
	for i := range c.BGPPeerProfiles {
		nameBFD(&c.BGPPeerProfiles[i].BGPPeer)
	}
	for _, v := range c.VirtualRouters {
		if v.BGP != nil {
			for i := range v.BGP.Neighbors {
				nameBFD(&v.BGP.Neighbors[i].BGPPeer)
			}
		}
		// An OSPF interface names one too (D389).
		if v.OSPF != nil {
			for _, oi := range v.OSPF.Interfaces {
				if name := bgpopt.Set(oi.Options).Str("bfd_profile"); name != "" {
					named[name] = true
				}
			}
		}
	}
	for _, f := range config.BuiltinBFDProfiles() {
		if named[f.Name] {
			bfdProfiles = append(bfdProfiles, f)
		}
	}
	if Protocols(c).BFD && len(bfdProfiles) > 0 {
		var p strings.Builder
		p.WriteString("bfd\n")
		for _, f := range bfdProfiles {
			fmt.Fprintf(&p, " profile %s\n", f.Name)
			for _, l := range bgpopt.Render(bgpopt.ScopeBFD, bgpopt.Set(f.Options), nil) {
				p.WriteString("  " + l + "\n")
			}
			p.WriteString(" exit\n !\n")
		}
		p.WriteString("exit\n!\n")
		bfd = []string{p.String()}
	}
	for _, list := range [][]string{chains, policy(c), bfd, ifaces, routers} {
		for _, r := range list {
			b.WriteString(r)
		}
	}
	return b.String(), skipped
}

// MapName is the routing daemon's name for a route map as it applies to one
// address family. A dot cannot be in a name the admin gives.
func MapName(name, family string) string {
	if family == config.FamilyIPv6 {
		return name + ".v6"
	}
	return name + ".v4"
}

// listName is the routing daemon's name for the community list or AS path
// list of one rule of a route map. A dot cannot be in a name the admin
// gives, so it cannot be the name of anything else.
func listName(routeMap string, rule int) string { return fmt.Sprintf("%s.r%d", routeMap, rule+1) }

// policy renders the prefix lists and the route maps. A prefix list and a
// route map may hold both address families; the routing daemon gets one of
// each per family. One route map with the matches of both families would
// not do: each of the daemon's programs drops the matches it does not
// know, and a rule without its match accepts every route (lab, D148).
func policy(c *config.Config) []string {
	var out []string
	has := map[string][2]bool{} // list name: has IPv4, has IPv6 entries
	for _, l := range c.PrefixLists {
		var b strings.Builder
		var h [2]bool
		for _, v4 := range []bool{true, false} {
			seq := 0
			for _, e := range l.Entries {
				p, err := netip.ParsePrefix(e.Prefix)
				if err != nil || p.Addr().Is4() != v4 {
					continue
				}
				seq += 5
				kw, action := "ipv6", config.Permit
				if v4 {
					kw, h[0] = "ip", true
				} else {
					h[1] = true
				}
				if e.IsDeny() {
					action = config.Deny
				}
				fmt.Fprintf(&b, "%s prefix-list %s seq %d %s %s", kw, l.Name, seq, action, p.Masked())
				if e.GE > 0 {
					fmt.Fprintf(&b, " ge %d", e.GE)
				}
				if e.LE > 0 {
					fmt.Fprintf(&b, " le %d", e.LE)
				}
				b.WriteString("\n")
			}
		}
		has[l.Name] = h
		if b.Len() > 0 {
			out = append(out, b.String()+"!\n")
		}
	}
	bgp := Protocols(c).BGP
	// The lists only BGP has (D227): without BGP no running program knows
	// their commands.
	if bgp {
		listed := func(head string, list []config.ListEntry) {
			var b strings.Builder
			for i, e := range list {
				action := config.Permit
				if e.IsDeny() {
					action = config.Deny
				}
				fmt.Fprintf(&b, "%s seq %d %s %s\n", head, 5*(i+1), action, strings.Join(strings.Fields(e.Value), " "))
			}
			if b.Len() > 0 {
				out = append(out, b.String()+"!\n")
			}
		}
		for _, l := range c.ASPathLists {
			listed("bgp as-path access-list "+l.Name, l.Entries)
		}
		for _, l := range c.CommunityLists {
			word := map[string]string{config.CommunityStandard: "community-list", config.CommunityLarge: "large-community-list", config.CommunityExtended: "extcommunity-list"}[l.KindOf()]
			form := "standard"
			if l.Regex {
				form = "expanded"
			}
			listed("bgp "+word+" "+form+" "+l.Name, l.Entries)
		}
	}
	for _, m := range c.RouteMaps {
		// A route map about communities or the AS path is BGP's alone.
		// Without BGP its lists would be commands no running program
		// knows, and nothing can use it (the commit refuses OSPF).
		if m.BGPOnly() && !bgp {
			continue
		}
		// The community and the AS path a rule is about become lists of
		// the routing daemon, one per rule, named after the route map.
		for i, r := range m.Rules {
			if r.Community != "" {
				out = append(out, fmt.Sprintf("bgp community-list standard %s permit %s\n!\n", listName(m.Name, i), r.Community))
			}
			var paths []string
			if r.OriginAS != 0 {
				paths = append(paths, fmt.Sprintf("bgp as-path access-list %s-o permit _%d$\n", listName(m.Name, i), r.OriginAS))
			}
			if r.ThroughAS != 0 {
				paths = append(paths, fmt.Sprintf("bgp as-path access-list %s-t permit _%d_\n", listName(m.Name, i), r.ThroughAS))
			}
			if len(paths) > 0 {
				out = append(out, strings.Join(paths, "")+"!\n")
			}
		}
		for fi, fam := range []string{config.FamilyIPv4, config.FamilyIPv6} {
			entries := 0
			for i, r := range m.Rules {
				match := ""
				if r.PrefixList != "" {
					// A list with no network of this family fits no
					// route of this family.
					if !has[r.PrefixList][fi] {
						continue
					}
					kw := "ip"
					if fam == config.FamilyIPv6 {
						kw = "ipv6"
					}
					match = fmt.Sprintf(" match %s address prefix-list %s\n", kw, r.PrefixList)
				}
				if r.Community != "" {
					match += fmt.Sprintf(" match community %s\n", listName(m.Name, i))
				}
				if r.OriginAS != 0 {
					match += fmt.Sprintf(" match as-path %s-o\n", listName(m.Name, i))
				}
				if r.ThroughAS != 0 {
					match += fmt.Sprintf(" match as-path %s-t\n", listName(m.Name, i))
				}
				action := config.Permit
				if r.IsDeny() {
					action = config.Deny
				}
				var sets strings.Builder
				if r.LocalPreference > 0 {
					fmt.Fprintf(&sets, " set local-preference %d\n", r.LocalPreference)
				}
				if r.Metric != nil {
					fmt.Fprintf(&sets, " set metric %d\n", *r.Metric)
				}
				if len(r.Prepend) > 0 {
					sets.WriteString(" set as-path prepend")
					for _, as := range r.Prepend {
						fmt.Fprintf(&sets, " %d", as)
					}
					sets.WriteString("\n")
				}
				if len(r.Communities) > 0 {
					sets.WriteString(" set community " + strings.Join(r.Communities, " "))
					if !r.ReplaceCommunities {
						sets.WriteString(" additive")
					}
					sets.WriteString("\n")
				}
				// Everything further the rule matches and sets (D227).
				named := func(kind, value string) string {
					if kind == bgpopt.RefRouteMap {
						return MapName(value, fam)
					}
					return value
				}
				more := bgpopt.Render(bgpopt.ScopeRouteMap, bgpopt.Set(r.Options), named)
				if fam == config.FamilyIPv6 {
					more = bgpopt.Render6(bgpopt.ScopeRouteMap, bgpopt.Set(r.Options), named)
				}
				for _, l := range more {
					sets.WriteString(" " + l + "\n")
				}
				out = append(out, fmt.Sprintf("route-map %s %s %d\n%s%sexit\n!\n", MapName(m.Name, fam), action, 10*(i+1), match, sets.String()))
				entries++
			}
			// With no entry the route map would not exist for the routing
			// daemon, and what is done with a route map that does not
			// exist is not the same everywhere. This one refuses all.
			if entries == 0 {
				out = append(out, fmt.Sprintf("route-map %s deny 10\nexit\n!\n", MapName(m.Name, fam)))
			}
		}
	}
	return out
}

// Uses says which routing protocols a configuration needs, so that only
// those daemons run.
type Uses struct{ BGP, BFD, OSPF, OSPF6 bool }

// Protocols returns what the configuration uses.
func Protocols(c *config.Config) Uses {
	var u Uses
	for _, v := range c.VirtualRouters {
		if v.BGP.IsEnabled() && v.BGP.ASN != 0 {
			u.BGP = true
			for _, nb := range v.BGP.Neighbors {
				u.BFD = u.BFD || nb.BFD
			}
			for _, nb := range v.BGP.Neighbors {
				if pg := c.PeerProfile(nb.Profile); pg != nil {
					u.BFD = u.BFD || pg.BFD
				}
			}
		}
		if v.OSPF.IsEnabled() {
			for _, oi := range v.OSPF.Interfaces {
				u.OSPF = u.OSPF || oi.Has(config.FamilyIPv4)
				u.OSPF6 = u.OSPF6 || oi.Has(config.FamilyIPv6)
				u.BFD = u.BFD || oi.BFD
			}
		}
	}
	return u
}

func famName(v4 bool) string {
	if v4 {
		return config.FamilyIPv4
	}
	return config.FamilyIPv6
}
