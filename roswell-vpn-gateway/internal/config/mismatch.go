// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"fmt"
	"strings"
)

// A configuration mismatch (SPEC §8.8, D237): the configuration holds what
// belongs to a gateway that is neither this one nor the other member of
// its cluster, and nothing that belongs to this one. That is a
// configuration restored onto other hardware, a gateway that was reset
// and joined again, or a copy of a gateway. The admin then says which
// gateway of the configuration this one is.

// GatewaySummary says in words what one gateway of the configuration owns.
type GatewaySummary struct {
	UUID, Name       string
	Hostname         string
	Management       []string
	Interfaces       []string
	TunnelInterfaces []string
	VirtualRouters   []string
	VPNConnections   []string
}

// owns reports whether the section holds anything.
func (g *Gateway) owns() bool {
	return g != nil && (len(g.Interfaces)+len(g.TunnelInterfaces)+len(g.Loopbacks)+len(g.VirtualRouters)+len(g.VPNConnections) > 0 || (g.Management != nil && !g.Management.Empty()))
}

func (g *Gateway) summary() GatewaySummary {
	out := GatewaySummary{UUID: g.UUID, Name: g.Name}
	if g.Management != nil {
		out.Hostname, out.Management = g.Management.Hostname, g.Management.Addresses
	}
	addrs := func(a []string) string {
		if len(a) == 0 {
			return "no address"
		}
		return strings.Join(a, ", ")
	}
	for _, in := range g.Interfaces {
		out.Interfaces = append(out.Interfaces, in.Label+": "+addrs(in.Addresses))
	}
	for _, t := range g.TunnelInterfaces {
		out.TunnelInterfaces = append(out.TunnelInterfaces, t.Label()+": "+addrs(t.Addresses))
	}
	for _, l := range g.Loopbacks {
		out.TunnelInterfaces = append(out.TunnelInterfaces, l.Label()+": "+addrs(l.Addresses))
	}
	for _, v := range g.VirtualRouters {
		var has []string
		if n := len(v.StaticRoutes); n > 0 {
			has = append(has, fmt.Sprintf("%d static routes", n))
		}
		if v.BGP != nil {
			has = append(has, fmt.Sprintf("BGP AS %d with %d neighbors", v.BGP.ASN, len(v.BGP.Neighbors)))
		}
		if v.OSPF != nil {
			has = append(has, fmt.Sprintf("OSPF on %d interfaces", len(v.OSPF.Interfaces)))
		}
		if n := len(v.NAT); n > 0 {
			has = append(has, fmt.Sprintf("%d NAT rules", n))
		}
		out.VirtualRouters = append(out.VirtualRouters, v.Name+": "+strings.Join(has, ", "))
	}
	for _, v := range g.VPNConnections {
		line := v.Name
		if v.LocalAddress != "" {
			line += " from " + v.LocalAddress
		}
		if v.OutsideInterface != "" {
			line += " (" + v.OutsideInterface + ")"
		}
		out.VPNConnections = append(out.VPNConnections, line)
	}
	return out
}

// Strangers returns the gateways of the configuration that own something
// and are neither this gateway nor one of the others given (the other
// member of the cluster), and whether this gateway owns anything itself.
// A configuration without sections has neither.
func (c *Config) Strangers(others ...string) (strangers []GatewaySummary, own bool) {
	if c.origin == nil {
		return nil, false
	}
	known := map[string]bool{c.gateway: true}
	for _, o := range others {
		known[o] = true
	}
	for i := range c.origin.Gateways {
		g := &c.origin.Gateways[i]
		switch {
		case !g.owns():
		case g.UUID == c.gateway:
			own = true
		case !known[g.UUID]:
			strangers = append(strangers, g.summary())
		}
	}
	return strangers, own
}

// TakeOver returns the configuration with everything that belonged to the
// gateway "from" now belonging to this one (SPEC §8.8, re-association):
// this gateway's view of it, to be committed. It is refused when this
// gateway owns something already, or from is not in the configuration.
func (c *Config) TakeOver(from string) (*Config, error) {
	if c.origin == nil || c.gateway == "" {
		return nil, fmt.Errorf("the configuration has no gateways to select from")
	}
	if from == c.gateway {
		return nil, fmt.Errorf("that is this gateway already")
	}
	text, err := c.origin.Marshal()
	if err != nil {
		return nil, err
	}
	s, err := ParseShared(text)
	if err != nil {
		return nil, err
	}
	if s.section(c.gateway).owns() {
		return nil, fmt.Errorf("this gateway already has its own values in the configuration. If the gateway continues, these values will be lost")
	}
	g := s.section(from)
	if !g.owns() {
		return nil, fmt.Errorf("the configuration has no values of gateway %s", from)
	}
	// This gateway's empty section, if it has one, makes way.
	kept := s.Gateways[:0]
	for _, x := range s.Gateways {
		if x.UUID != c.gateway {
			kept = append(kept, x)
		}
	}
	s.Gateways = kept
	g = s.section(from)
	g.UUID, g.Name = c.gateway, c.gatewayName
	return s.View(c.gateway, c.gatewayName), nil
}
