// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strings"
)

// The LLDP tab of Management (D247): whether the gateway listens for its
// neighbors, on which interfaces it also says who it is, and what it
// hears. Beside each interface are its speed and duplex, as the card says
// them: the gateway shows them and sets neither.

type lldpNeighbor struct {
	Device       string   `json:"device"`
	Label        string   `json:"label"`
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	ChassisID    string   `json:"chassis_id"`
	PortID       string   `json:"port_id"`
	PortDescr    string   `json:"port_description"`
	Management   []string `json:"management"`
	Capabilities []string `json:"capabilities"`
	VLAN         string   `json:"vlan"`
	Age          string   `json:"age"`
}

type lldpData struct {
	apiError
	Enabled   bool           `json:"enabled"`
	Transmit  []string       `json:"transmit"`
	Running   bool           `json:"running"`
	Neighbors []lldpNeighbor `json:"neighbors"`
	// Ports are the interfaces LLDP is about: the management interfaces
	// and every Ethernet interface with a label.
	Ports []port
}

// Sends reports whether the gateway sends on the interface with the label.
func (d *lldpData) Sends(label string) bool { return has(d.Transmit, label) }

// Heard counts the neighbors on one of the gateway's interfaces.
func (d *lldpData) Heard(device string) int {
	n := 0
	for _, nb := range d.Neighbors {
		if nb.Device == device {
			n++
		}
	}
	return n
}

func (s *Server) lldpLoad(tok string, p *page, r *http.Request) *lldpData {
	d := &lldpData{}
	if status, err := s.API.Do("GET", "/api/v1/lldp", tok, nil, d); err != nil || status != http.StatusOK {
		p.Error = "The LLDP settings could not be read."
	}
	said, problems, notice := p.Error, p.Problems, p.Notice
	p.Tab = "lldp"
	s.loadSystem(tok, p, r)
	if said != "" || len(problems) > 0 {
		p.Error, p.Problems = said, problems
	}
	if notice != "" {
		p.Notice = notice
	}
	s.fillPorts(tok, p)
	for _, pt := range p.PortList {
		// A VLAN is no cable of its own, and a card without a label is not used.
		if pt.Label != "" && pt.Parent == "" {
			d.Ports = append(d.Ports, pt)
		}
	}
	return d
}

func (s *Server) lldpPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.LLDP = s.lldpLoad(tok, &p, r)
	s.render(w, http.StatusOK, "lldp.html", p)
}

func (s *Server) lldpPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	transmit := []string{}
	for _, l := range r.PostForm["transmit"] {
		if l = strings.TrimSpace(l); l != "" {
			transmit = append(transmit, l)
		}
	}
	enabled := r.PostFormValue("enabled") != ""
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/lldp", tok, map[string]any{"enabled": enabled, "transmit": transmit}, &ans)
	if p.result(status, err, ans) {
		http.Redirect(w, r, "/management/lldp?done=saved", http.StatusSeeOther)
		return
	}
	d := s.lldpLoad(tok, &p, r)
	d.Enabled, d.Transmit = enabled, transmit
	p.LLDP = d
	s.render(w, http.StatusOK, "lldp.html", p)
}
