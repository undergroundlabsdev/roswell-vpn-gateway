// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// Cluster Addresses (D248), under Interfaces: addresses that belong to the
// cluster and move to the other member when the one that holds them
// fails. A VPN Connection on one of them is a Failover tunnel.

type clusterIface struct {
	Label     string   `json:"label"`
	Addresses []string `json:"addresses"`
	Own       []string `json:"own"`
}

// V4 and V6 are the interface's cluster addresses of each family, as the
// form shows them: one field each.
func (c clusterIface) V4() string { return c.family(true) }
func (c clusterIface) V6() string { return c.family(false) }

func (c clusterIface) family(is4 bool) string {
	var out []string
	for _, a := range c.Addresses {
		if p, err := netip.ParsePrefix(a); err != nil && is4 || err == nil && p.Addr().Is4() == is4 {
			out = append(out, a)
		}
	}
	return strings.Join(out, ", ")
}

// Outside reports whether the interface faces the peers.
func (c clusterIface) Outside() bool { return strings.HasPrefix(c.Label, "OUT-") }

type clusterAddrData struct {
	apiError
	VRID       int            `json:"vrid"`
	Interfaces []clusterIface `json:"interfaces"`
	Role       string         `json:"role"`
	Tunnels    []string       `json:"tunnels"`
	Preferred  string         `json:"preferred"`
	Members    []struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
		Own  bool   `json:"own"`
	} `json:"members"`
}

// PreferredHere: the gateway asked is the preferred member.
func (d *clusterAddrData) PreferredHere() bool {
	for _, m := range d.Members {
		if m.Own && m.UUID == d.Preferred && d.Preferred != "" {
			return true
		}
	}
	return false
}

// RoleText says who holds the addresses, as this member sees it.
func (d *clusterAddrData) RoleText() string {
	return map[string]string{"active": "Active: this member holds the cluster addresses, and the other member waits",
		"standby": "Standby: the other member holds the cluster addresses",
		"idle":    "Not in use: this gateway has no other member that can take the addresses"}[d.Role]
}

func (s *Server) clusterAddrLoad(tok string, p *page) *clusterAddrData {
	d := &clusterAddrData{}
	if status, err := s.API.Do("GET", "/api/v1/cluster-addresses", tok, nil, d); err != nil || status != http.StatusOK {
		p.Error = "The cluster addresses could not be read."
	}
	return d
}

func (s *Server) clusterAddrPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Cluster Addresses", "cluster-addresses")
	if !ok {
		return
	}
	p.Notice = map[string]string{"saved": "The change is saved to the candidate configuration.", "released": "The addresses are handed over. In a few seconds, the other member takes the addresses and starts the Failover tunnels."}[r.URL.Query().Get("done")]
	p.ClusterAddr = s.clusterAddrLoad(tok, &p)
	s.render(w, http.StatusOK, "clusteraddresses.html", p)
}

func (s *Server) clusterAddrPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Cluster Addresses", "cluster-addresses")
	if !ok {
		return
	}
	if r.PostFormValue("action") == "release" {
		var ans configResult
		status, err := s.API.Do("POST", "/api/v1/cluster-addresses/release", tok, nil, &ans)
		if p.result(status, err, ans) {
			http.Redirect(w, r, "/interfaces/cluster?done=released", http.StatusSeeOther)
			return
		}
		p.ClusterAddr = s.clusterAddrLoad(tok, &p)
		s.render(w, http.StatusOK, "clusteraddresses.html", p)
		return
	}
	d := s.clusterAddrLoad(tok, &p)
	vrid, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("vrid")))
	if strings.TrimSpace(r.PostFormValue("vrid")) != "" && vrid == 0 {
		vrid = -1 // not a number: refused by the check, with its reason
	}
	preferred := strings.TrimSpace(r.PostFormValue("preferred"))
	type entry struct {
		Label     string   `json:"label"`
		Addresses []string `json:"addresses"`
	}
	var list []entry
	for i := range d.Interfaces {
		in := &d.Interfaces[i]
		in.Addresses = nil
		for _, field := range []string{"v4-", "v6-"} {
			for _, a := range strings.FieldsFunc(r.PostFormValue(field+in.Label), func(c rune) bool { return c == ',' || c == ' ' }) {
				in.Addresses = append(in.Addresses, a)
			}
		}
		list = append(list, entry{Label: in.Label, Addresses: in.Addresses})
	}
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/cluster-addresses", tok, map[string]any{"vrid": vrid, "interfaces": list, "preferred": preferred}, &ans)
	if p.result(status, err, ans) {
		http.Redirect(w, r, "/interfaces/cluster?done=saved", http.StatusSeeOther)
		return
	}
	d.VRID, d.Preferred = vrid, preferred
	p.ClusterAddr = d
	s.render(w, http.StatusOK, "clusteraddresses.html", p)
}
