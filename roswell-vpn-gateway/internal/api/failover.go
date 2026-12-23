// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"
	"strings"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// Cluster addresses through the API (D248): the settings of the
// candidate, and this member's role for them now.

// ClusterAddresses is the settings; Role and Tunnels are read only.
type ClusterAddresses struct {
	VRID       int                `json:"vrid"`
	Interfaces []ClusterInterface `json:"interfaces"`
	// Preferred is the UUID of the member that takes the addresses back
	// when it returns (D265); empty for none. Members, read only, are the
	// gateways to choose from.
	Preferred string          `json:"preferred"`
	Members   []ClusterMember `json:"members"`
	// Role: "active", "standby", "idle" (configured, and nothing moves
	// them), or "" when none is in force.
	Role string `json:"role"`
	// Tunnels: the VPN Connections of the candidate on a cluster address.
	Tunnels []string `json:"tunnels"`
}

// ClusterMember is a gateway of the configuration; Own is the one asked.
type ClusterMember struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
	Own  bool   `json:"own"`
}

// ClusterInterface is an Outside or Inside interface and its cluster
// addresses; Own, read only, are this gateway's own addresses there.
type ClusterInterface struct {
	Label     string   `json:"label"`
	Addresses []string `json:"addresses"`
	Own       []string `json:"own"`
}

func (s *Server) clusterAddrGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	out := ClusterAddresses{VRID: c.ClusterAddresses.ID(), Interfaces: []ClusterInterface{}, Tunnels: []string{}}
	out.Members = []ClusterMember{}
	if c.ClusterAddresses != nil {
		out.Preferred = c.ClusterAddresses.Preferred
	}
	if c.Gateway() != "" {
		out.Members = append(out.Members, ClusterMember{UUID: c.Gateway(), Name: c.GatewayName(), Own: true})
	}
	for _, g := range c.OtherGateways() {
		out.Members = append(out.Members, ClusterMember{UUID: g.UUID, Name: g.Name})
	}
	for _, in := range c.Interfaces {
		ci := ClusterInterface{Label: in.Label, Addresses: []string{}, Own: list(in.Addresses)}
		for _, p := range c.ClusterAddressesOf(in.Label) {
			ci.Addresses = append(ci.Addresses, p.String())
		}
		out.Interfaces = append(out.Interfaces, ci)
	}
	for i := range c.VPNConnections {
		if v := &c.VPNConnections[i]; c.Failover(v) {
			out.Tunnels = append(out.Tunnels, v.Name)
		}
	}
	if sess.role != accounts.RoleAuditor {
		if resp, err := s.Backend(control.Request{Op: control.OpFailover}); err == nil && resp.Error == "" && resp.Failover != nil {
			out.Role = resp.Failover.Role
		}
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) clusterAddrPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in ClusterAddresses
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	ca := &config.ClusterAddresses{VRID: in.VRID, Preferred: strings.TrimSpace(in.Preferred)}
	if ca.VRID == config.DefaultVRID {
		ca.VRID = 0
	}
	for _, ci := range in.Interfaces {
		var addrs []string
		for _, a := range ci.Addresses {
			if a = strings.TrimSpace(a); a != "" {
				addrs = append(addrs, a)
			}
		}
		if len(addrs) > 0 {
			ca.Interfaces = append(ca.Interfaces, config.ClusterInterface{Label: ci.Label, Addresses: addrs})
		}
	}
	c.ClusterAddresses = ca
	if len(ca.Interfaces) == 0 && ca.VRID == 0 && ca.Preferred == "" {
		c.ClusterAddresses = nil
	}
	s.store(w, r, sess, c)
}

// clusterAddrRelease hands the cluster addresses to the other member, at
// once and not through the candidate.
func (s *Server) clusterAddrRelease(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	resp, err := s.Backend(control.Request{By: sess.name, Op: control.OpFailoverRelease})
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		fail(w, http.StatusConflict, "refused", resp.Error)
	default:
		reply(w, http.StatusOK, map[string]any{"done": true})
	}
}
