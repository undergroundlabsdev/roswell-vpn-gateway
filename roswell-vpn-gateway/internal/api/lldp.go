// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// LLDP through the API (D247): the settings of the candidate, and the
// neighbors the gateway hears now.

// LLDP is the settings; Neighbors and Running are read only.
type LLDP struct {
	Enabled  bool     `json:"enabled"`
	Transmit []string `json:"transmit"`
	// Running: LLDP is in force (the running configuration has it enabled).
	Running   bool                   `json:"running"`
	Neighbors []control.LLDPNeighbor `json:"neighbors"`
}

func (s *Server) lldpGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	out := LLDP{Transmit: []string{}, Neighbors: []control.LLDPNeighbor{}}
	if c.LLDP != nil {
		out.Enabled, out.Transmit = c.LLDP.Enabled, list(c.LLDP.Transmit)
	}
	if run, _, ok := s.load(w, sess, "running"); ok {
		out.Running = run.LLDP.On()
	} else {
		return
	}
	// What is heard is status: every role but the auditor's.
	if out.Running && sess.role != accounts.RoleAuditor {
		if resp, err := s.Backend(control.Request{Op: control.OpLLDP}); err == nil && resp.Error == "" && resp.LLDP != nil {
			out.Neighbors = resp.LLDP
		}
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) lldpPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in LLDP
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	c.LLDP = &config.LLDP{Enabled: in.Enabled, Transmit: in.Transmit}
	if !in.Enabled && len(in.Transmit) == 0 {
		c.LLDP = nil
	}
	s.store(w, r, sess, c)
}
