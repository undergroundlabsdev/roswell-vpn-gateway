// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
)

// RouteStatus is one route of a routing table as the routing daemon has it.
type RouteStatus struct {
	// Instance is a Virtual Router name, or the label of an Outside
	// interface for its outside routing instance.
	Instance    string
	Destination string
	// Origin is where the route comes from: connected, static, bgp, ospf.
	Origin string
	// NextHops are the ways the route sends traffic; more than one when
	// the traffic is shared between them.
	NextHops []RouteHop
	// Distance orders routes of different origins to one destination,
	// Metric routes of one origin; lower wins in both.
	Distance, Metric int
	Age              string
	// Used is false for a route that is known but not in use, because a
	// better one to the same destination is.
	Used bool
}

// RouteHop is one next hop of a route.
type RouteHop struct {
	Gateway   string // empty when the destination is on the interface itself
	Interface string // a label where one is known, else the device
	Discard   bool
}

// MaxRoutes is the most routes Routes returns for one routing instance;
// a full Internet table does not belong on a page.
const MaxRoutes = 2000

type frrRoute struct {
	Prefix    string `json:"prefix"`
	Protocol  string `json:"protocol"`
	Selected  bool   `json:"selected"`
	Installed bool   `json:"installed"`
	Distance  int    `json:"distance"`
	Metric    int    `json:"metric"`
	Uptime    string `json:"uptime"`
	Nexthops  []struct {
		IP          string `json:"ip"`
		Interface   string `json:"interfaceName"`
		Unreachable bool   `json:"unreachable"`
		Blackhole   bool   `json:"blackhole"`
		Reject      bool   `json:"reject"`
		Active      bool   `json:"active"`
	} `json:"nexthops"`
}

// names maps the operating system's names back to the configuration's:
// routing instances to Virtual Routers and Outside labels, devices to
// interface labels.
func (e *Engine) names(ctx context.Context, c *config.Config, st *localstate.State) (inst, label map[string]string) {
	inst, label = map[string]string{}, map[string]string{}
	for _, v := range c.VirtualRouters {
		if n, ok := config.VRNumber(v.Name); ok {
			inst[e.P.InstanceName(platform.Instance{Kind: platform.VPN, Number: n})] = v.Name
		}
	}
	for _, in := range c.Interfaces {
		if ref, ok := config.ParseInterface(in.Label); ok && ref.Outside {
			inst[e.P.InstanceName(platform.Instance{Kind: platform.Outside, Number: ref.Number})] = ref.Parent()
		}
	}
	dev, _, _ := devices(ctx, e.P, c, st)
	for l, d := range dev {
		label[d] = l
	}
	for _, t := range c.TunnelInterfaces {
		label[e.P.TunnelDevice(t.ID)] = t.Label()
	}
	return inst, label
}

// Routes returns the routing table of every Virtual Router and of every
// Outside interface's routing instance, and how many routes were left out
// because an instance has more than MaxRoutes. The management network's
// own table is not the product's and is not shown. Left out as well: the
// gateway's own addresses, IPv6 link-local networks, and the entry by
// which the operating system drops what has no route. IPv4 networks in
// 169.254.0.0/16 stay: that is where tunnel addresses usually are.
func (e *Engine) Routes(ctx context.Context, c *config.Config, st *localstate.State) (out []RouteStatus, more int) {
	v4, v6, _ := e.P.RoutingTables(ctx)
	inst, label := e.names(ctx, c, st)
	per := map[string][]RouteStatus{}
	for _, text := range []string{v4, v6} {
		var all map[string]map[string][]frrRoute
		if json.Unmarshal([]byte(text), &all) != nil {
			continue
		}
		for iname, table := range all {
			name, ok := inst[iname]
			if !ok {
				continue
			}
			for _, entries := range table {
				for _, r := range entries {
					p, err := netip.ParsePrefix(r.Prefix)
					if err != nil || r.Protocol == "local" || r.Protocol == "kernel" || (p.Addr().Is6() && p.Addr().IsLinkLocalUnicast()) {
						continue
					}
					s := RouteStatus{Instance: name, Destination: p.String(), Origin: r.Protocol, Distance: r.Distance, Metric: r.Metric,
						Age: r.Uptime, Used: r.Selected && r.Installed}
					if s.Origin == "ospf6" {
						s.Origin = "ospf"
					}
					for _, h := range r.Nexthops {
						hop := RouteHop{Gateway: h.IP, Interface: h.Interface, Discard: h.Unreachable || h.Blackhole || h.Reject}
						if l, ok := label[h.Interface]; ok {
							hop.Interface = l
						}
						s.NextHops = append(s.NextHops, hop)
					}
					per[name] = append(per[name], s)
				}
			}
		}
	}
	names := make([]string, 0, len(per))
	for n := range per {
		names = append(names, n)
	}
	// Virtual Routers first, then the Outside interfaces.
	sort.Slice(names, func(i, j int) bool {
		vi, vj := strings.HasPrefix(names[i], "VR-"), strings.HasPrefix(names[j], "VR-")
		if vi != vj {
			return vi
		}
		return names[i] < names[j]
	})
	for _, n := range names {
		rs := per[n]
		sort.SliceStable(rs, func(i, j int) bool {
			a, _ := netip.ParsePrefix(rs[i].Destination)
			b, _ := netip.ParsePrefix(rs[j].Destination)
			if a.Addr().Is4() != b.Addr().Is4() {
				return a.Addr().Is4()
			}
			if c := a.Addr().Compare(b.Addr()); c != 0 {
				return c < 0
			}
			if a.Bits() != b.Bits() {
				return a.Bits() < b.Bits()
			}
			return rs[i].Used && !rs[j].Used
		})
		if len(rs) > MaxRoutes {
			more += len(rs) - MaxRoutes
			rs = rs[:MaxRoutes]
		}
		out = append(out, rs...)
	}
	return out, more
}

// BFDStatus is one BFD session.
type BFDStatus struct {
	VirtualRouter, Peer, Local, Interface string
	State                                 string // up | down
	Detail                                string // the routing daemon's own word, when not up
	Since                                 string // how long in this state
	// For says which protocols watch the session: BGP, OSPF.
	For []string
}

// BFD returns the BFD sessions of the Virtual Routers.
func (e *Engine) BFD(ctx context.Context, c *config.Config, st *localstate.State) []BFDStatus {
	uses := false
	for _, v := range c.VirtualRouters {
		if v.BGP.IsEnabled() {
			for _, n := range v.BGP.Neighbors {
				uses = uses || n.BFD
				if g := c.PeerProfile(n.Profile); g != nil {
					uses = uses || g.BFD
				}
			}
		}
		if v.OSPF != nil {
			for _, oi := range v.OSPF.Interfaces {
				uses = uses || oi.BFD
			}
		}
	}
	if !uses {
		return nil
	}
	text, _ := e.P.BFDPeers(ctx)
	var peers []struct {
		Peer      string `json:"peer"`
		Local     string `json:"local"`
		VRF       string `json:"vrf"`
		Interface string `json:"interface"`
		Status    string `json:"status"`
		Uptime    int64  `json:"uptime"`
		Downtime  int64  `json:"downtime"`
	}
	if json.Unmarshal([]byte(text), &peers) != nil {
		return nil
	}
	inst, label := e.names(ctx, c, st)
	var out []BFDStatus
	for _, p := range peers {
		vr, ok := inst[p.VRF]
		if !ok {
			continue
		}
		s := BFDStatus{VirtualRouter: vr, Peer: p.Peer, Local: p.Local, Interface: p.Interface, State: "down", Detail: p.Status, Since: span(p.Downtime)}
		if l, ok := label[p.Interface]; ok {
			s.Interface = l
		}
		if p.Status == "up" {
			s.State, s.Detail, s.Since = "up", "", span(p.Uptime)
		}
		if v := c.VR(vr); v != nil {
			if v.BGP != nil {
				for _, n := range v.BGP.Neighbors {
					if a, err := netip.ParseAddr(n.Address); err == nil && (n.BFD || profileBFD(c, n.Profile)) && a.String() == p.Peer {
						s.For = append(s.For, "BGP")
					}
				}
			}
			if v.OSPF != nil {
				for _, oi := range v.OSPF.Interfaces {
					if oi.BFD && oi.Interface == s.Interface {
						// OSPFv3 speaks from link-local addresses, OSPFv2
						// from the interface's IPv4 address.
						if a, err := netip.ParseAddr(p.Peer); err == nil && (a.Is4() && oi.Has(config.FamilyIPv4) || a.IsLinkLocalUnicast() && oi.Has(config.FamilyIPv6)) {
							s.For = append(s.For, "OSPF")
						}
					}
				}
			}
		}
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].VirtualRouter != out[j].VirtualRouter {
			return out[i].VirtualRouter < out[j].VirtualRouter
		}
		return out[i].Peer < out[j].Peer
	})
	return out
}

// span writes a number of seconds the way the routing daemon writes the
// age of a session: 00:12:01, or 3d04h05m.
func span(sec int64) string {
	if sec <= 0 {
		return ""
	}
	d, h, m, s := sec/86400, sec%86400/3600, sec%3600/60, sec%60
	if d > 0 {
		return fmt.Sprintf("%dd%02dh%02dm", d, h, m)
	}
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}

// profileBFD reports whether a peer profile turns BFD on for the
// neighbors that name it.
func profileBFD(c *config.Config, name string) bool {
	g := c.PeerProfile(name)
	return g != nil && g.BFD
}
