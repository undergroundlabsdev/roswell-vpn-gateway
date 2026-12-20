// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// Remote syslog through the API (D319): the candidate's settings.

// Syslog is the settings.
type Syslog struct {
	Enabled bool                  `json:"enabled"`
	Servers []config.SyslogServer `json:"servers"`
	// Running: the log is sent (the running configuration has it on).
	Running bool `json:"running"`
	// TrustedCAs: the PKI's trusted CAs, to choose from.
	TrustedCAs []string `json:"trusted_cas"`
}

func (s *Server) syslogGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	out := Syslog{Servers: []config.SyslogServer{}}
	if c.Syslog != nil {
		out.Enabled, out.Servers = c.Syslog.Enabled, append(out.Servers, c.Syslog.Servers...)
	}
	run, _, ok := s.load(w, sess, "running")
	if !ok {
		return
	}
	out.Running = run.Syslog.On()
	out.TrustedCAs = []string{}
	if resp, err := s.Backend(control.Request{Op: control.OpPKI, Sub: control.PKIList}); err == nil && resp != nil {
		for _, it := range resp.PKI {
			if it.Kind == control.PKIKindTrusted {
				out.TrustedCAs = append(out.TrustedCAs, it.Name)
			}
		}
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) syslogPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in Syslog
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	c.Syslog = &config.Syslog{Enabled: in.Enabled, Servers: in.Servers}
	if !in.Enabled && len(in.Servers) == 0 {
		c.Syslog = nil
	}
	s.store(w, r, sess, c)
}
