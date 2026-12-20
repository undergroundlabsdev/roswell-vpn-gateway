// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
)

// BGPRoute is one route exchanged with a BGP neighbor.
type BGPRoute struct {
	Prefix  string
	NextHop string
	ASPath  string // empty for a route of this gateway's own
	// LocalPref and Metric as BGP holds them; -1 when not set.
	LocalPref, Metric int
	// Received routes only: Accepted is false for a route the neighbor
	// sent and the route map refused; Best is true when the route is the
	// one BGP uses for its destination.
	Accepted, Best bool
	// Loop is true for a received route that was dropped because its path
	// already holds this gateway's own AS number: the gateway's own route
	// coming back, which BGP drops before any route map is asked.
	Loop bool
}

// NeighborRoutes is what one BGP neighbor sent and what it was sent.
type NeighborRoutes struct {
	VirtualRouter, Neighbor string
	// RouteMapIn and RouteMapOut are the route maps chosen for it.
	RouteMapIn, RouteMapOut string
	Received, Sent          []BGPRoute
	// Refused is the number of received routes the route map refused.
	// RefusedKnown is false when the routing daemon does not yet keep what
	// the neighbor sent, so refused routes cannot be listed.
	Refused      int
	RefusedKnown bool
	// Filtered is the routing daemon's own list of the routes the inbound
	// policy refused (filtered-routes), and Counts its count of the
	// neighbor's prefixes by state (prefix-counts), per address family (D255).
	Filtered []BGPRoute
	Counts   []PrefixCount
}

// PrefixCount is one line of the routing daemon's prefix-counts report.
type PrefixCount struct {
	Family, What string
	N            int
}

// prefixCountOrder is the order the routing daemon prints them in.
var prefixCountOrder = []string{"Adj-in", "Damped", "Removed", "History", "Stale", "Valid", "All RIB", "PfxCt counted", "PfxCt Best Selected", "Useable", "Unsorted"}

func prefixCounts(family, text string) []PrefixCount {
	var top struct {
		PfxCounter *int           `json:"pfxCounter"`
		Walk       map[string]int `json:"ribTableWalkCounters"`
	}
	if json.Unmarshal([]byte(text), &top) != nil || top.PfxCounter == nil {
		return nil
	}
	out := []PrefixCount{{family, "PfxCt", *top.PfxCounter}}
	for _, k := range prefixCountOrder {
		if n, ok := top.Walk[k]; ok {
			out = append(out, PrefixCount{family, k, n})
		}
	}
	return out
}

type frrBGPPath struct {
	Network   string `json:"network"`
	Path      string `json:"path"`
	Metric    *int   `json:"metric"`
	LocPrf    *int   `json:"locPrf"`
	Best      bool   `json:"bestpath"`
	NextHop   string `json:"nextHop"`
	NextHopV6 string `json:"nextHopGlobal"`
	Nexthops  []struct {
		IP    string `json:"ip"`
		Scope string `json:"scope"`
	} `json:"nexthops"`
}

func (p frrBGPPath) route(prefix string) BGPRoute {
	r := BGPRoute{Prefix: prefix, ASPath: shortPath(p.Path), LocalPref: -1, Metric: -1, Best: p.Best, NextHop: p.NextHop}
	if r.NextHop == "" {
		r.NextHop = p.NextHopV6
	}
	// The address to send to: the global one where there are two.
	for _, h := range p.Nexthops {
		if r.NextHop == "" || h.Scope == "global" {
			r.NextHop = h.IP
		}
	}
	if p.Metric != nil {
		r.Metric = *p.Metric
	}
	if p.LocPrf != nil {
		r.LocalPref = *p.LocPrf
	}
	return r
}

// bgpPaths reads one of the routing daemon's per-neighbor reports. The
// three reports hold their routes under different keys, and one of them
// as a list of paths per network where the others have one path.
func bgpPaths(text string) (map[string]frrBGPPath, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &top) != nil {
		return nil, false
	}
	out := map[string]frrBGPPath{}
	found := false
	for _, key := range []string{"routes", "advertisedRoutes", "receivedRoutes"} {
		raw, ok := top[key]
		if !ok {
			continue
		}
		found = true
		var lists map[string][]frrBGPPath
		if json.Unmarshal(raw, &lists) == nil {
			for prefix, l := range lists {
				if len(l) > 0 {
					out[prefix] = l[0]
				}
			}
			continue
		}
		var single map[string]frrBGPPath
		if json.Unmarshal(raw, &single) == nil {
			for prefix, p := range single {
				out[prefix] = p
			}
		}
	}
	return out, found
}

// NeighborRoutes returns the routes received from and sent to one
// configured BGP neighbor of a Virtual Router, in the address families it
// is active in.
func (e *Engine) NeighborRoutes(ctx context.Context, c *config.Config, vr, neighbor string) (*NeighborRoutes, error) {
	v := c.VR(vr)
	if v == nil || v.BGP == nil {
		return nil, fmt.Errorf("Virtual Router %s has no BGP", vr)
	}
	var nb *config.BGPNeighbor
	addr, err := netip.ParseAddr(neighbor)
	for i := range v.BGP.Neighbors {
		if a, e2 := netip.ParseAddr(v.BGP.Neighbors[i].Address); err == nil && e2 == nil && a == addr {
			nb = &v.BGP.Neighbors[i]
		}
	}
	if nb == nil {
		return nil, fmt.Errorf("%s is not a BGP neighbor of %s", neighbor, vr)
	}
	num, _ := config.VRNumber(v.Name)
	inst := e.P.InstanceName(platform.Instance{Kind: platform.VPN, Number: num})
	var fams []string
	for _, f := range []string{config.FamilyIPv4, config.FamilyIPv6} {
		if c.BGPActive(nb, f) {
			fams = append(fams, f)
		}
	}
	// A setting of the neighbor, or else of its peer group.
	setting := func(fam, key string) string {
		if s := nb.Family(fam).Str(key); s != "" {
			return s
		}
		if g := c.PeerProfile(nb.Profile); g != nil {
			return g.Family(fam).Str(key)
		}
		return ""
	}
	out := &NeighborRoutes{VirtualRouter: vr, Neighbor: addr.String(), RefusedKnown: true}
	for _, f := range fams {
		if out.RouteMapIn == "" {
			out.RouteMapIn = setting(f, "route_map_in")
		}
		if out.RouteMapOut == "" {
			out.RouteMapOut = setting(f, "route_map_out")
		}
	}
	for _, fam := range fams {
		ask := func(kind string) (map[string]frrBGPPath, bool) {
			text, _ := e.P.BGPNeighborRoutes(ctx, inst, fam, addr, kind)
			return bgpPaths(text)
		}
		accepted, _ := ask(platform.BGPAccepted)
		for prefix, p := range accepted {
			r := p.route(prefix)
			r.Accepted = true
			out.Received = append(out.Received, r)
		}
		// What the neighbor sent, before any policy, as the routing daemon
		// lists it (D254): nothing is worked out here. It has the list only
		// where it keeps what the neighbor sent, and says so where it does
		// not. How many of them it filtered is its own count as well.
		all, ok := ask(platform.BGPReceived)
		if !ok {
			out.RefusedKnown = false
		}
		for prefix, p := range all {
			r := p.route(prefix)
			r.Best = false
			out.Received = append(out.Received, r)
		}
		// What the inbound policy refused: the routing daemon's own list.
		if filtered, ok := ask(platform.BGPFiltered); ok {
			out.Refused += len(filtered)
			for prefix, p := range filtered {
				r := p.route(prefix)
				r.Best = false
				out.Filtered = append(out.Filtered, r)
			}
		}
		if text, err := e.P.BGPNeighborRoutes(ctx, inst, fam, addr, platform.BGPCounts); err == nil {
			out.Counts = append(out.Counts, prefixCounts(fam, text)...)
		}
		sent, _ := ask(platform.BGPSent)
		for prefix, p := range sent {
			out.Sent = append(out.Sent, p.route(prefix))
		}
	}
	for _, l := range []*[]BGPRoute{&out.Received, &out.Sent, &out.Filtered} {
		rs := *l
		sort.SliceStable(rs, func(i, j int) bool {
			a, _ := netip.ParsePrefix(rs[i].Prefix)
			b, _ := netip.ParsePrefix(rs[j].Prefix)
			if a.Addr().Is4() != b.Addr().Is4() {
				return a.Addr().Is4()
			}
			if c := a.Addr().Compare(b.Addr()); c != 0 {
				return c < 0
			}
			return a.Bits() < b.Bits()
		})
		if len(rs) > MaxRoutes {
			*l = rs[:MaxRoutes]
		}
	}
	return out, nil
}
