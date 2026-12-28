// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"encoding/json"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/localstate"
)

// OSPFStatus is one OSPF neighbor, or an interface that has none.
type OSPFStatus struct {
	VirtualRouter, Interface string
	Family                   string // IPv4 | IPv6
	Neighbor                 string // the neighbor's router ID; empty: none found
	State                    string // up | connecting | down
	Detail                   string // the routing daemon's own word for the state
	Since                    string
}

// ospfSeen is a neighbor as the routing daemon reports it. role is the
// neighbor's part on the network: DR, Backup or BDR, DROther; "-" or
// PointToPoint on a link with two ends.
type ospfSeen struct{ id, state, role, since string }

// collectOSPF finds every neighbor in the routing daemon's report, whatever
// routing instance it is listed under, keyed by the device it was seen on.
// The two protocols and the one-instance and several-instance forms of
// the report differ in shape; the neighbors themselves do not.
func collectOSPF(text string) map[string][]ospfSeen {
	out := map[string][]ospfSeen{}
	var root any
	if json.Unmarshal([]byte(text), &root) != nil {
		return out
	}
	str := func(m map[string]any, keys ...string) string {
		for _, k := range keys {
			if s, ok := m[k].(string); ok {
				return s
			}
		}
		return ""
	}
	one := func(id string, m map[string]any) {
		dev := str(m, "ifaceName", "interfaceName")
		dev, _, _ = strings.Cut(dev, ":")
		if dev == "" {
			return
		}
		if id == "" {
			id = str(m, "neighborId")
		}
		state := str(m, "converged", "state")
		word, role, _ := strings.Cut(str(m, "nbrState"), "/") // OSPFv2: Full/DR, 2-Way/DROther, Full/-
		if state == "" || state == "Down" {
			state = word
		}
		if role == "" {
			role = str(m, "ifState") // OSPFv3
		}
		out[dev] = append(out[dev], ospfSeen{id, state, role, str(m, "upTime", "duration")})
	}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, child := range t {
				if k != "neighbors" {
					walk(child)
					continue
				}
				switch n := child.(type) {
				case []any: // OSPFv3
					for _, e := range n {
						if m, ok := e.(map[string]any); ok {
							one("", m)
						}
					}
				case map[string]any: // OSPFv2: by router ID
					for id, list := range n {
						if l, ok := list.([]any); ok {
							for _, e := range l {
								if m, ok := e.(map[string]any); ok {
									one(id, m)
								}
							}
						}
					}
				}
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(root)
	return out
}

// OSPF returns the neighbors on every interface of the configuration that
// speaks OSPF. An interface without a neighbor is listed as down.
func (e *Engine) OSPF(ctx context.Context, c *config.Config, st *localstate.State) []OSPFStatus {
	var out []OSPFStatus
	var live [2]map[string][]ospfSeen
	asked := false
	var dev map[string]string
	for _, v := range c.VirtualRouters {
		if v.OSPF == nil {
			continue
		}
		if !asked {
			asked = true
			v2, v3, _ := e.P.OSPFNeighbors(ctx)
			live[0], live[1] = collectOSPF(v2), collectOSPF(v3)
			dev, _, _ = devices(ctx, e.P, c, st)
		}
		for _, oi := range v.OSPF.Interfaces {
			if v.OSPF.IsPassive(oi) || strings.HasPrefix(oi.Interface, "LO-") {
				continue
			}
			d := dev[oi.Interface]
			if t := c.Tunnel(oi.Interface); t != nil {
				d = e.P.TunnelDevice(t.ID)
			}
			for i, fam := range []string{config.FamilyIPv4, config.FamilyIPv6} {
				if !oi.Has(fam) {
					continue
				}
				name := []string{"IPv4", "IPv6"}[i]
				seen := live[i][d]
				if len(seen) == 0 {
					out = append(out, OSPFStatus{VirtualRouter: v.Name, Interface: oi.Interface, Family: name, State: "down"})
				}
				for _, n := range seen {
					s := OSPFStatus{VirtualRouter: v.Name, Interface: oi.Interface, Family: name, Neighbor: n.id, Since: n.since}
					s.State, s.Detail = ospfNeighborState(n.state, n.role)
					out = append(out, s)
				}
			}
		}
	}
	return out
}
