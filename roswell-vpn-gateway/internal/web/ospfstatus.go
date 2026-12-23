// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// OSPF as it runs (D232): the neighbors, interfaces, routes and link-state
// database of a Virtual Router. Nothing on the page changes the gateway.

type ospfStatus struct {
	apiError
	VirtualRouter string `json:"virtual_router"`
	Running       bool   `json:"running"`
	Instances     []struct {
		Version  int    `json:"version"`
		RouterID string `json:"router_id"`
		SPFAgo   string `json:"spf_ago"`
		ASBR     bool   `json:"asbr"`
		External int    `json:"external_lsas"`
	} `json:"instances"`
	Areas []struct {
		Version    int    `json:"version"`
		Area       string `json:"area"`
		Kind       string `json:"kind"`
		Interfaces int    `json:"interfaces"`
		Full       int    `json:"full_neighbors"`
		LSAs       int    `json:"lsas"`
		SPFRuns    int    `json:"spf_runs"`
	} `json:"areas"`
	Neighbors  []ospfPeer  `json:"neighbors"`
	Interfaces []ospfIf    `json:"interfaces"`
	Routes     []ospfRoute `json:"routes"`
	LSAs       []ospfLSA   `json:"lsas"`
}

type ospfPeer struct {
	Version   int    `json:"version"`
	RouterID  string `json:"router_id"`
	Address   string `json:"address"`
	Interface string `json:"interface"`
	Area      string `json:"area"`
	State     string `json:"state"`
	Detail    string `json:"detail"`
	Role      string `json:"role"`
	Priority  int    `json:"priority"`
	DeadIn    int    `json:"dead_in"`
	Since     string `json:"since"`
	Changes   int    `json:"changes"`
	BFD       string `json:"bfd"`
}

type ospfIf struct {
	Version   int    `json:"version"`
	Name      string `json:"name"`
	Area      string `json:"area"`
	Address   string `json:"address"`
	Up        bool   `json:"up"`
	State     string `json:"state"`
	Network   string `json:"network"`
	Cost      int    `json:"cost"`
	Priority  int    `json:"priority"`
	Hello     int    `json:"hello"`
	Dead      int    `json:"dead"`
	Passive   bool   `json:"passive"`
	Neighbors int    `json:"neighbors"`
	Adjacent  int    `json:"adjacent"`
}

type ospfRoute struct {
	Version     int    `json:"version"`
	Destination string `json:"destination"`
	Kind        string `json:"kind"`
	Cost        int    `json:"cost"`
	Area        string `json:"area"`
	NextHop     string `json:"next_hop"`
	Interface   string `json:"interface"`
}

type ospfLSA struct {
	Version   int    `json:"version"`
	Scope     string `json:"scope"`
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	AdvRouter string `json:"adv_router"`
	Age       int    `json:"age"`
	Sequence  string `json:"sequence"`
	Detail    string `json:"detail"`
}

func ospfVersion(v int) string { return fmt.Sprintf("OSPFv%d", v) }

func (n ospfPeer) Class() string { return stateClass(n.State) }
func (n ospfPeer) V() string     { return ospfVersion(n.Version) }
func (i ospfIf) V() string       { return ospfVersion(i.Version) }
func (r ospfRoute) V() string    { return ospfVersion(r.Version) }
func (l ospfLSA) V() string      { return ospfVersion(l.Version) }

// Find is what the filter box of a table looks through, in lower case.
func (n ospfPeer) Find() string {
	return strings.ToLower(strings.Join([]string{n.V(), n.RouterID, n.Address, n.Interface, n.Area, n.State, n.Detail}, " "))
}
func (i ospfIf) Find() string {
	return strings.ToLower(strings.Join([]string{i.V(), i.Name, i.Area, i.Address, i.State, i.Network}, " "))
}
func (r ospfRoute) Find() string {
	return strings.ToLower(strings.Join([]string{r.V(), r.Destination, r.Kind, r.Area, r.NextHop, r.Interface}, " "))
}
func (l ospfLSA) Find() string {
	return strings.ToLower(strings.Join([]string{l.V(), l.Scope, l.Kind, l.ID, l.AdvRouter, l.Detail}, " "))
}

// Full counts the neighbors with a full adjacency.
func (o *ospfStatus) Full() int {
	n := 0
	for _, p := range o.Neighbors {
		if p.State == "up" {
			n++
		}
	}
	return n
}

func ospfStatusTab(t string) string {
	switch t {
	case "interfaces", "routes", "database":
		return t
	}
	return "neighbors"
}

func (s *Server) ospfStatusPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "OSPF status", "routing")
	if !ok {
		return
	}
	q := r.URL.Query()
	if !s.ospfOpen(tok, &p, q.Get("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	p.Tab = ospfStatusTab(q.Get("tab"))
	o := &ospfStatus{}
	status, err := s.API.Do("GET", "/api/v1/ospf-status?vr="+url.QueryEscape(p.VR.Name), tok, nil, o)
	switch {
	case err != nil:
		p.Error = "The state of OSPF could not be read."
	case status == http.StatusForbidden:
		p.Error = "Your role does not let you see the routing tables."
	case status != http.StatusOK:
		p.Error = "The state of OSPF could not be read."
	}
	if p.Error != "" {
		o = &ospfStatus{VirtualRouter: p.VR.Name}
	}
	p.OSPFStatus = o
	s.render(w, http.StatusOK, "ospfstatus.html", p)
}
