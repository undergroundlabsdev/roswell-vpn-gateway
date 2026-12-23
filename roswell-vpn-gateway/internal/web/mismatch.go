// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
)

// The configuration mismatch page (SPEC §8.8, D237): shown while the
// configuration belongs to a gateway that is not this one. The admin says
// which gateway of the configuration this machine is.

type mismatchGateway struct {
	UUID             string   `json:"uuid"`
	Name             string   `json:"name"`
	Hostname         string   `json:"hostname"`
	Management       []string `json:"management"`
	Interfaces       []string `json:"interfaces"`
	TunnelInterfaces []string `json:"tunnel_interfaces"`
	VirtualRouters   []string `json:"virtual_routers"`
	VPNConnections   []string `json:"vpn_connections"`
}

type mismatchData struct {
	apiError
	Mismatch bool              `json:"mismatch"`
	Warning  bool              `json:"warning"`
	UUID     string            `json:"uuid"`
	Hostname string            `json:"hostname"`
	Gateways []mismatchGateway `json:"gateways"`
	// Report is what the gateway said after the choice.
	Report []string
}

func (s *Server) mismatchLoad(tok string, p *page) {
	m := &mismatchData{}
	if status, err := s.API.Do("GET", "/api/v1/mismatch", tok, nil, m); err != nil || status != http.StatusOK {
		p.Error = "The gateways of the configuration could not be read."
	}
	p.MismatchData = m
	// This machine's own interfaces, to tell it by.
	s.fillPorts(tok, p)
}

func (s *Server) mismatchPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Configuration Mismatch", "mismatch")
	if !ok {
		return
	}
	s.mismatchLoad(tok, &p)
	s.render(w, http.StatusOK, "mismatch.html", p)
}

func (s *Server) mismatchPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Configuration Mismatch", "mismatch")
	if !ok {
		return
	}
	uuid := r.PostFormValue("uuid")
	switch {
	case p.Role != "superuser":
		p.Error = "Only a superuser can select which gateway this machine is."
	case uuid == "":
		p.Error = "Select the gateway of the configuration that this machine is."
	case r.PostFormValue("sure") == "":
		p.Error = "To continue, set Take Over the Chosen Gateway's Configuration to Yes."
	}
	var report []string
	if p.Error == "" {
		var ans struct {
			apiError
			Report   []string `json:"report"`
			Problems []string `json:"problems"`
		}
		status, err := s.API.Do("POST", "/api/v1/mismatch", tok, map[string]string{"uuid": uuid}, &ans)
		switch {
		case err != nil:
			p.Error = "The gateway did not answer."
		case status != http.StatusOK:
			p.Error, p.Problems = "The action was not done: "+ans.Message+".", ans.Problems
		default:
			p.Notice, report = "This gateway took over that configuration.", ans.Report
			// The banner goes with the mismatch.
			p.Over = s.loadOverview(tok)
		}
	}
	s.mismatchLoad(tok, &p)
	p.MismatchData.Report = report
	s.render(w, http.StatusOK, "mismatch.html", p)
}
