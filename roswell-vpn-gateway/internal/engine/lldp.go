// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
)

// LLDPNeighbors returns the devices heard over LLDP, by the gateway's
// interface (D247).
func (e *Engine) LLDPNeighbors(ctx context.Context, c *config.Config, st *localstate.State) ([]control.LLDPNeighbor, error) {
	out := []control.LLDPNeighbor{}
	if !c.LLDP.On() {
		return out, nil
	}
	text, err := e.P.LLDPNeighbors(ctx)
	if err != nil || text == "" {
		return out, err
	}
	labelOf := map[string]string{}
	for label, a := range st.Labels {
		labelOf[a.Device] = label
	}
	for _, n := range parseLLDP(text) {
		n.Label = labelOf[n.Device]
		out = append(out, n)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Device < out[j].Device })
	return out, nil
}

// lldpValue is the daemon's way of writing one value, or several.
type lldpValue []struct {
	Value string `json:"value"`
}

func (v lldpValue) first() string {
	if len(v) == 0 {
		return ""
	}
	return v[0].Value
}

// parseLLDP reads "lldpcli -f json0 show neighbors details".
func parseLLDP(text string) []control.LLDPNeighbor {
	var top struct {
		LLDP []struct {
			Interface []struct {
				Name    string `json:"name"`
				Age     string `json:"age"`
				Chassis []struct {
					ID []struct {
						Type, Value string
					} `json:"id"`
					Name       lldpValue `json:"name"`
					Descr      lldpValue `json:"descr"`
					MgmtIP     lldpValue `json:"mgmt-ip"`
					Capability []struct {
						Type    string `json:"type"`
						Enabled bool   `json:"enabled"`
					} `json:"capability"`
				} `json:"chassis"`
				Port []struct {
					ID []struct {
						Type, Value string
					} `json:"id"`
					Descr lldpValue `json:"descr"`
				} `json:"port"`
				VLAN []struct {
					ID   string `json:"vlan-id"`
					PVID bool   `json:"pvid"`
				} `json:"vlan"`
			} `json:"interface"`
		} `json:"lldp"`
	}
	if json.Unmarshal([]byte(text), &top) != nil {
		return nil
	}
	var out []control.LLDPNeighbor
	for _, l := range top.LLDP {
		for _, in := range l.Interface {
			n := control.LLDPNeighbor{Device: in.Name, Age: strings.TrimPrefix(in.Age, "0 day, "), Management: []string{}, Capabilities: []string{}}
			if len(in.Chassis) > 0 {
				ch := in.Chassis[0]
				n.Name, n.Description = ch.Name.first(), ch.Descr.first()
				if len(ch.ID) > 0 {
					n.ChassisID = ch.ID[0].Value
				}
				for _, m := range ch.MgmtIP {
					// A link-local address tells nobody where to go.
					if !strings.HasPrefix(strings.ToLower(m.Value), "fe80:") {
						n.Management = append(n.Management, m.Value)
					}
				}
				for _, cp := range ch.Capability {
					if cp.Enabled {
						n.Capabilities = append(n.Capabilities, cp.Type)
					}
				}
			}
			if len(in.Port) > 0 {
				if len(in.Port[0].ID) > 0 {
					n.PortID = in.Port[0].ID[0].Value
				}
				n.PortDescr = in.Port[0].Descr.first()
			}
			for _, v := range in.VLAN {
				if v.PVID || n.VLAN == "" {
					n.VLAN = v.ID
				}
			}
			out = append(out, n)
		}
	}
	return out
}
