// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"

	"roswell-vpn-gateway/internal/bgpopt"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/platform"
)

// The values the routing daemon leaves out of its detail-routes report
// because they are the defaults (D256). Local preference has its own, said
// in the head of the report.
const (
	defaultLocalPref = 100
	defaultWeight    = 0
	defaultMetric    = 0
	// worstMetric is what a missing MED counts as with "bestpath med
	// missing-as-worst": the highest there is.
	worstMetric = 4294967295
)

// BGPDetail returns the routing daemon's detail-routes report of a Virtual
// Router, both address families, with the defaults filled in.
func (e *Engine) BGPDetail(ctx context.Context, c *config.Config, vr string) (*control.BGPDetail, error) {
	v := c.VR(vr)
	if v == nil {
		return nil, fmt.Errorf("there is no Virtual Router %s", vr)
	}
	out := &control.BGPDetail{VirtualRouter: v.Name, DefaultLocalPref: defaultLocalPref, DefaultMED: defaultMetric, Routes: []control.BGPDetailRoute{}}
	if v.BGP != nil && bgpopt.Set(v.BGP.Options).Bool("bestpath_med_missing_as_worst") {
		out.DefaultMED = worstMetric
	}
	if v.BGP == nil {
		return out, nil
	}
	out.Running, out.LocalAS, out.RouterID = v.BGP.IsEnabled() && v.BGP.ASN != 0, v.BGP.ASN, v.BGP.RouterID
	if !out.Running {
		return out, nil
	}
	num, _ := config.VRNumber(v.Name)
	inst := e.P.InstanceName(platform.Instance{Kind: platform.VPN, Number: num})
	for _, fam := range []string{config.FamilyIPv4, config.FamilyIPv6} {
		text, _ := e.P.BGPDetailRoutes(ctx, inst, fam)
		rid, def, routes := bgpDetail(text, fam, out.DefaultMED)
		if out.RouterID == "" {
			out.RouterID = rid
		}
		if def != 0 {
			out.DefaultLocalPref = def
		}
		out.Routes = append(out.Routes, routes...)
	}
	return out, nil
}

// bgpDetail reads "show bgp vrf X <family> detail-routes json".
func bgpDetail(text, family string, defaultMED int) (routerID string, defaultLocPrf int, out []control.BGPDetailRoute) {
	type str struct {
		String string `json:"string"`
	}
	var top struct {
		RouterID      string `json:"routerId"`
		DefaultLocPrf int    `json:"defaultLocPrf"`
		Routes        map[string][]struct {
			ASPath   str    `json:"aspath"`
			Origin   string `json:"origin"`
			Metric   *int   `json:"metric"`
			LocPrf   *int   `json:"locPrf"`
			Weight   *int   `json:"weight"`
			Valid    bool   `json:"valid"`
			Sourced  bool   `json:"sourced"`
			Local    bool   `json:"local"`
			BestPath struct {
				Overall bool   `json:"overall"`
				Reason  string `json:"selectionReason"`
			} `json:"bestpath"`
			Community  str `json:"community"`
			Large      str `json:"largeCommunity"`
			Ext        str `json:"extendedCommunity"`
			LastUpdate str `json:"lastUpdate"`
			NextHops   []struct {
				IP    string `json:"ip"`
				Scope string `json:"scope"`
			} `json:"nexthops"`
			Peer struct {
				ID       string `json:"peerId"`
				RouterID string `json:"routerId"`
				Type     string `json:"type"`
			} `json:"peer"`
		} `json:"routes"`
	}
	if json.Unmarshal([]byte(text), &top) != nil {
		return "", 0, nil
	}
	def := top.DefaultLocPrf
	if def == 0 {
		def = defaultLocalPref
	}
	for prefix, paths := range top.Routes {
		for _, p := range paths {
			r := control.BGPDetailRoute{Family: family, Prefix: prefix, Paths: len(paths), ASPath: shortPath(p.ASPath.String), NextHops: []string{},
				From: p.Peer.ID, PeerRouterID: p.Peer.RouterID, PeerType: p.Peer.Type, Origin: p.Origin,
				Valid: p.Valid, Sourced: p.Sourced, Local: p.Local, Best: p.BestPath.Overall, Reason: p.BestPath.Reason,
				Community: p.Community.String, LargeCommunity: p.Large.String, ExtCommunity: p.Ext.String, LastUpdate: p.LastUpdate.String}
			for _, nh := range p.NextHops {
				r.NextHops = append(r.NextHops, nh.IP)
			}
			// What the report leaves out stands at its default.
			r.Metric, r.MetricDefault = defaultMED, true
			if p.Metric != nil {
				r.Metric, r.MetricDefault = *p.Metric, false
			}
			r.LocalPref, r.LocalPrefDefault = def, true
			if p.LocPrf != nil {
				r.LocalPref, r.LocalPrefDefault = *p.LocPrf, false
			}
			r.Weight, r.WeightDefault = defaultWeight, true
			if p.Weight != nil {
				r.Weight, r.WeightDefault = *p.Weight, false
			}
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, _ := netip.ParsePrefix(out[i].Prefix)
		b, _ := netip.ParsePrefix(out[j].Prefix)
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c < 0
		}
		if a.Bits() != b.Bits() {
			return a.Bits() < b.Bits()
		}
		return out[i].Best && !out[j].Best
	})
	if len(out) > MaxRoutes {
		out = out[:MaxRoutes]
	}
	return top.RouterID, top.DefaultLocPrf, out
}
