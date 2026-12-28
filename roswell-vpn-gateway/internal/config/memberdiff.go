// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"fmt"
	"maps"
	"slices"

	"roswell-vpn-gateway/internal/bgpopt"
)

// The routing of a Virtual Router is each gateway's own (D24): the static
// routes, the BGP and the OSPF are in the gateway's section. So the
// settings that are usually the same on the members of a cluster are set
// two times, and they drift apart. This file says what is different on the
// other gateways of the file, and copies the settings from one (D393).

// MemberRouting is what the routing of one Virtual Router has on another
// gateway of the file that is different from this view's. Each word names
// a setting, as the pages name it. An empty list: nothing is different.
type MemberRouting struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
	// BGP and OSPF: the settings and the redistribution, not what is each
	// gateway's own (the router ID, the networks, the neighbors, the OSPF
	// interfaces). The number of neighbors is named when it is different.
	BGP  []string `json:"bgp"`
	OSPF []string `json:"ospf"`
	// StaticRoutes: how many routes only one of the two has.
	StaticRoutes []string `json:"static_routes"`
}

// RoutingOfOthers compares the routing of a Virtual Router in this view
// with that of each other gateway of the file.
func (c *Config) RoutingOfOthers(vr string) []MemberRouting {
	here := c.VR(vr)
	if here == nil {
		return nil
	}
	var out []MemberRouting
	for _, g := range c.OtherGateways() {
		m := MemberRouting{UUID: g.UUID, Name: g.Name, BGP: []string{}, OSPF: []string{}, StaticRoutes: []string{}}
		there := &VirtualRouter{}
		if v := c.origin.View(g.UUID, g.Name).VR(vr); v != nil {
			there = v
		}
		m.BGP = bgpDifference(here.BGP, there.BGP)
		m.OSPF = ospfDifference(here.OSPF, there.OSPF)
		m.StaticRoutes = routesDifference(here.StaticRoutes, there.StaticRoutes)
		out = append(out, m)
	}
	return out
}

// isOn is the Administrative State of BGP or OSPF: absent means enabled.
func isOn(b *bool) bool { return b == nil || *b }

// setDifference names the settings of a table that two sets do not have
// the same; more is added to each name (the family).
func setDifference(scope bgpopt.Scope, a, b bgpopt.Set, more string) []string {
	var out []string
	for _, o := range bgpopt.Options(scope) {
		if fmt.Sprint(a[o.Key]) != fmt.Sprint(b[o.Key]) {
			out = append(out, o.Label+more)
		}
	}
	return out
}

func bgpDifference(a, b *BGP) []string {
	out := []string{}
	switch {
	case a == nil && b == nil:
		return out
	case a == nil:
		return []string{"BGP is set there and not here"}
	case b == nil:
		return []string{"BGP is set here and not there"}
	}
	add := func(differs bool, name string) {
		if differs && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	add(isOn(a.Enabled) != isOn(b.Enabled), "Administrative State")
	add(a.ASN != b.ASN, "AS number")
	add(a.Keepalive != b.Keepalive || a.Hold != b.Hold, "Timers")
	add(a.GracefulRestart != b.GracefulRestart || a.RestartTime != b.RestartTime || a.StalePathTime != b.StalePathTime, "Graceful Restart")
	add(a.MaxPaths != b.MaxPaths, "Maximum Paths (ECMP)")
	add(a.LocalPreference != b.LocalPreference, "Default Local Preference")
	add(a.AlwaysCompareMED != b.AlwaysCompareMED, "Always Compare MED")
	add(a.DeterministicMED != b.DeterministicMED, "Deterministic MED")
	out = append(out, setDifference(bgpopt.ScopeInstance, bgpopt.Set(a.Options), bgpopt.Set(b.Options), "")...)
	out = append(out, setDifference(bgpopt.ScopeInstanceAF, bgpopt.Set(a.IPv4), bgpopt.Set(b.IPv4), " (IPv4)")...)
	out = append(out, setDifference(bgpopt.ScopeInstanceAF, bgpopt.Set(a.IPv6), bgpopt.Set(b.IPv6), " (IPv6)")...)
	add(!slices.Equal(sorted(a.Redistribute), sorted(b.Redistribute)) || !maps.Equal(a.RedistributeMaps, b.RedistributeMaps) ||
		!maps.Equal(a.RedistributeMetrics, b.RedistributeMetrics), "the redistribution")
	add(len(a.Neighbors) != len(b.Neighbors), fmt.Sprintf("the number of neighbors (%d, and %d here)", len(b.Neighbors), len(a.Neighbors)))
	return out
}

func ospfDifference(a, b *OSPF) []string {
	out := []string{}
	switch {
	case a == nil && b == nil:
		return out
	case a == nil:
		return []string{"OSPF is set there and not here"}
	case b == nil:
		return []string{"OSPF is set here and not there"}
	}
	if isOn(a.Enabled) != isOn(b.Enabled) {
		out = append(out, "Administrative State")
	}
	out = append(out, setDifference(bgpopt.ScopeOSPF, bgpopt.Set(a.Options), bgpopt.Set(b.Options), "")...)
	if !slices.Equal(sorted(a.Redistribute), sorted(b.Redistribute)) || !maps.Equal(a.RedistributeMaps, b.RedistributeMaps) {
		out = append(out, "the redistribution")
	}
	if fmt.Sprint(a.Areas) != fmt.Sprint(b.Areas) {
		out = append(out, "the areas")
	}
	return out
}

// routesDifference counts the static routes that only one of the two has.
// The comment of a route is not a difference.
func routesDifference(a, b []StaticRoute) []string {
	only := func(of, in []StaticRoute) int {
		n := 0
		for _, r := range of {
			r.Comment = ""
			if !slices.ContainsFunc(in, func(o StaticRoute) bool { o.Comment = ""; return o == r }) {
				n++
			}
		}
		return n
	}
	out := []string{}
	count := func(n int, where string) {
		switch n {
		case 0:
		case 1:
			out = append(out, "1 route is only "+where)
		default:
			out = append(out, fmt.Sprintf("%d routes are only %s", n, where))
		}
	}
	count(only(b, a), "there")
	count(only(a, b), "here")
	return out
}

func sorted(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

// CopyRoutingFrom gives the BGP or the OSPF (what: "bgp" or "ospf") of a
// Virtual Router in this view the settings and the redistribution that
// another gateway of the file has. What is each gateway's own stays: the
// router ID, the networks, the aggregates and the neighbors of BGP; the
// router ID and the interfaces of OSPF.
func (c *Config) CopyRoutingFrom(vr, what, uuid string) error {
	if what != "bgp" && what != "ospf" {
		return fmt.Errorf("only BGP and OSPF can be copied")
	}
	here := c.VR(vr)
	if here == nil {
		return fmt.Errorf("there is no Virtual Router %s", vr)
	}
	var from *Gateway
	for _, g := range c.OtherGateways() {
		if g.UUID == uuid {
			from = &g
		}
	}
	if from == nil {
		return fmt.Errorf("%s is not a gateway of this configuration", uuid)
	}
	there := c.origin.View(from.UUID, from.Name).VR(vr)
	name := from.Name
	if name == "" {
		name = from.UUID
	}
	switch what {
	case "bgp":
		if there == nil || there.BGP == nil {
			return fmt.Errorf("%s has no BGP in %s", name, vr)
		}
		src, dst := there.BGP, here.BGP
		if dst == nil {
			dst = &BGP{}
			here.BGP = dst
		}
		dst.Enabled = nil
		if !isOn(src.Enabled) {
			off := false
			dst.Enabled = &off
		}
		dst.ASN, dst.Instance = src.ASN, src.Instance
		dst.Options, dst.IPv4, dst.IPv6 = maps.Clone(src.Options), maps.Clone(src.IPv4), maps.Clone(src.IPv6)
		dst.Redistribute, dst.RedistributeMaps, dst.RedistributeMetrics = slices.Clone(src.Redistribute), maps.Clone(src.RedistributeMaps), maps.Clone(src.RedistributeMetrics)
	case "ospf":
		if there == nil || there.OSPF == nil {
			return fmt.Errorf("%s has no OSPF in %s", name, vr)
		}
		src, dst := there.OSPF, here.OSPF
		if dst == nil {
			dst = &OSPF{}
			here.OSPF = dst
		}
		dst.Enabled = nil
		if !isOn(src.Enabled) {
			off := false
			dst.Enabled = &off
		}
		dst.Options = maps.Clone(src.Options)
		dst.Redistribute, dst.RedistributeMaps = slices.Clone(src.Redistribute), maps.Clone(src.RedistributeMaps)
		dst.Areas = nil
		for _, a := range src.Areas {
			a.Options, a.Ranges = maps.Clone(a.Options), slices.Clone(a.Ranges)
			dst.Areas = append(dst.Areas, a)
		}
	}
	return nil
}
