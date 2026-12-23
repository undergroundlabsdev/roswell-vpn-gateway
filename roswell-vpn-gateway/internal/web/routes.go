// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

type bfdJSON struct {
	VirtualRouter string   `json:"virtual_router"`
	Peer          string   `json:"peer"`
	Local         string   `json:"local"`
	Interface     string   `json:"interface"`
	State         string   `json:"state"`
	Detail        string   `json:"detail"`
	Since         string   `json:"since"`
	For           []string `json:"for"`
	Class         string   `json:"-"`
}

type routeJSON struct {
	Instance    string `json:"instance"`
	Destination string `json:"destination"`
	Origin      string `json:"origin"`
	NextHops    []struct {
		Gateway   string `json:"gateway"`
		Interface string `json:"interface"`
		Discard   bool   `json:"discard"`
	} `json:"next_hops"`
	Distance int    `json:"distance"`
	Metric   int    `json:"metric"`
	Age      string `json:"age"`
	Used     bool   `json:"used"`

	// Taken marks the route an address looked up would follow.
	Taken bool `json:"-"`
}

// From is the route's origin as the page writes it.
func (r routeJSON) From() string {
	switch r.Origin {
	case "bgp":
		return "BGP"
	case "ospf":
		return "OSPF"
	}
	return r.Origin
}

// routeTable is the routes of one Virtual Router or Outside interface.
type routeTable struct {
	Name    string
	Outside bool
	Routes  []routeJSON
	// Lookup is the address the table was narrowed to, if any.
	Lookup string
}

// loadRoutes fills the page with the routing tables that keep accepts, as
// they are right now. With an address to look up, only the routes that
// lead to it are kept, and in each table the one traffic takes is marked:
// the longest that is in use.
func (s *Server) loadRoutes(tok string, p *page, lookup string, keep func(instance string) bool) {
	var ans struct {
		apiError
		Routes []routeJSON `json:"routes"`
		More   int         `json:"more"`
	}
	status, err := s.API.Do("GET", "/api/v1/routes", tok, nil, &ans)
	switch {
	case err != nil:
		p.Error = "The routing tables could not be read."
	case status != http.StatusOK:
		p.Error = ans.Message
	}
	p.RoutesMore = ans.More
	var want netip.Addr
	if q := strings.TrimSpace(lookup); q != "" {
		p.Lookup = q
		a, perr := netip.ParseAddr(q)
		if perr != nil {
			if pre, e2 := netip.ParsePrefix(q); e2 == nil {
				a, perr = pre.Addr(), nil
			}
		}
		if perr != nil {
			p.Error = "That is not an address. Type an address, for example 10.203.10.7 or 2001:db8::7."
			p.Lookup = ""
		} else {
			want = a
		}
	}
	for _, rt := range ans.Routes {
		if !keep(rt.Instance) {
			continue
		}
		if want.IsValid() {
			if pre, perr := netip.ParsePrefix(rt.Destination); perr != nil || !pre.Contains(want) {
				continue
			}
		}
		if len(p.Tables) == 0 || p.Tables[len(p.Tables)-1].Name != rt.Instance {
			p.Tables = append(p.Tables, routeTable{Name: rt.Instance, Outside: strings.HasPrefix(rt.Instance, "OUT-"), Lookup: p.Lookup})
		}
		t := &p.Tables[len(p.Tables)-1]
		t.Routes = append(t.Routes, rt)
	}
	if want.IsValid() {
		for i := range p.Tables {
			best, bits := -1, -1
			for j, rt := range p.Tables[i].Routes {
				if pre, _ := netip.ParsePrefix(rt.Destination); rt.Used && pre.Bits() > bits {
					best, bits = j, pre.Bits()
				}
			}
			if best >= 0 {
				p.Tables[i].Routes[best].Taken = true
			}
		}
	}
}

// bgpRoutes is what one BGP neighbor sent and what it was sent.
type bgpRoutes struct {
	apiError
	VirtualRouter string     `json:"virtual_router"`
	Neighbor      string     `json:"neighbor"`
	RouteMapIn    string     `json:"route_map_in"`
	RouteMapOut   string     `json:"route_map_out"`
	Received      []bgpRoute `json:"received"`
	Sent          []bgpRoute `json:"sent"`
	Refused       int        `json:"refused"`
	RefusedKnown  bool       `json:"refused_known"`
	Filtered      []bgpRoute `json:"filtered"`
	Counts        []struct {
		Family string `json:"family"`
		What   string `json:"what"`
		N      int    `json:"n"`
	} `json:"counts"`
}

type bgpRoute struct {
	Prefix    string `json:"prefix"`
	NextHop   string `json:"next_hop"`
	ASPath    string `json:"as_path"`
	LocalPref int    `json:"local_pref"`
	Metric    int    `json:"metric"`
	Accepted  bool   `json:"accepted"`
	Best      bool   `json:"best"`
	Loop      bool   `json:"loop"`
}

// Has reports whether a number of the route is set.
func (r bgpRoute) HasLocalPref() bool { return r.LocalPref >= 0 }
func (r bgpRoute) HasMetric() bool    { return r.Metric >= 0 }

// loadBGPRoutes fills the page with the routes of one neighbor of a
// Virtual Router; nothing when the neighbor is not in force yet.
func (s *Server) loadBGPRoutes(tok string, p *page, vr, neighbor string) {
	b := &bgpRoutes{}
	status, err := s.API.Do("GET", "/api/v1/bgp-routes?vr="+url.QueryEscape(vr)+"&neighbor="+url.QueryEscape(neighbor), tok, nil, b)
	switch {
	case err != nil:
		p.Error = "The routes of the neighbor could not be read."
	case status != http.StatusOK:
		p.Error = "The routes of " + neighbor + " cannot be shown because it is not an active neighbor yet. Commit first."
	default:
		p.BGPRoutes = b
	}
}
