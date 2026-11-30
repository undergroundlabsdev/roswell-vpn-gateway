// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"encoding/json"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
)

// NeighborStatus is the state of one configured BGP neighbor.
type NeighborStatus struct {
	VirtualRouter, Address, Description string
	RemoteAS                            uint32
	State                               string // up | connecting | down | disabled
	Detail                              string // the routing daemon's own word for the state
	Since                               string // how long the session is up, or down
	Received, Sent                      int    // prefixes, all address families together
	BFD                                 bool
}

type bgpPeer struct {
	State      string `json:"state"`
	PeerUptime string `json:"peerUptime"`
	PfxRcd     int    `json:"pfxRcd"`
	PfxSnt     int    `json:"pfxSnt"`
	MsgRcvd    int    `json:"msgRcvd"`
	MsgSent    int    `json:"msgSent"`
}

// parseBGP reads "show bgp vrf all summary json": per routing instance,
// per address family, the peers.
func parseBGP(text string) map[string]map[string][]bgpPeer {
	out := map[string]map[string][]bgpPeer{}
	var all map[string]map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &all) != nil {
		return out
	}
	for inst, fams := range all {
		for _, raw := range fams {
			var fam struct {
				Peers map[string]bgpPeer `json:"peers"`
			}
			if json.Unmarshal(raw, &fam) != nil {
				continue
			}
			for addr, p := range fam.Peers {
				if out[inst] == nil {
					out[inst] = map[string][]bgpPeer{}
				}
				out[inst][addr] = append(out[inst][addr], p)
			}
		}
	}
	return out
}

// Neighbors returns the state of every BGP neighbor of the configuration.
func (e *Engine) Neighbors(ctx context.Context, c *config.Config) []NeighborStatus {
	var out []NeighborStatus
	var live map[string]map[string][]bgpPeer
	for _, v := range c.VirtualRouters {
		if v.BGP == nil {
			continue
		}
		if live == nil {
			text, _ := e.P.BGPSummary(ctx)
			live = parseBGP(text)
		}
		num, _ := config.VRNumber(v.Name)
		peers := live[e.P.InstanceName(platform.Instance{Kind: platform.VPN, Number: num})]
		for _, n := range v.BGP.Neighbors {
			s := NeighborStatus{VirtualRouter: v.Name, Address: n.ID(), Description: n.Description, RemoteAS: n.RemoteAS, BFD: n.BFD, State: "down"}
			// What the neighbor leaves to its peer profile counts as its own.
			if g := c.PeerProfile(n.Profile); g != nil {
				if s.RemoteAS == 0 {
					s.RemoteAS = g.RemoteAS
				}
				s.BFD = s.BFD || g.BFD
			}
			if !n.IsEnabled() || !v.BGP.IsEnabled() {
				s.State = "disabled"
				out = append(out, s)
				continue
			}
			for i, p := range peers[n.Address] {
				s.Received += p.PfxRcd
				s.Sent += p.PfxSnt
				if i == 0 {
					s.Detail, s.Since = p.State, p.PeerUptime
				}
				switch p.State {
				case "Established":
					s.State = "up"
				case "Idle", "Idle (Admin)", "Idle (PfxCt)":
				default:
					if s.State != "up" {
						s.State = "connecting"
					}
				}
			}
			if s.Since == "never" {
				s.Since = ""
			}
			out = append(out, s)
		}
	}
	return out
}
