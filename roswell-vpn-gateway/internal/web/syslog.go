// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strconv"
	"strings"
)

// The Syslog tab of Management (D319): the gateway's log, the audit record
// included, sent to up to two servers.

type syslogServer struct {
	Address   string `json:"address"`
	Port      int    `json:"port,omitempty"`
	Transport string `json:"transport,omitempty"`
	TrustedCA string `json:"trusted_ca,omitempty"`
	Name      string `json:"name,omitempty"`
}

type syslogData struct {
	Enabled    bool           `json:"enabled"`
	Servers    []syslogServer `json:"servers"`
	Running    bool           `json:"running"`
	TrustedCAs []string       `json:"trusted_cas"`
}

// syslogSlot is one of the two servers of the form, with its number.
type syslogSlot struct {
	N int
	syslogServer
}

// Slots are the two servers of the form, the empty ones too.
func (d *syslogData) Slots() []syslogSlot {
	var out []syslogSlot
	for i := 0; i < 2; i++ {
		v := syslogServer{Transport: "tls"}
		if i < len(d.Servers) {
			v = d.Servers[i]
		}
		out = append(out, syslogSlot{N: i + 1, syslogServer: v})
	}
	return out
}

func (s *Server) syslogLoad(tok string, p *page, r *http.Request) *syslogData {
	d := &syslogData{}
	if status, err := s.API.Do("GET", "/api/v1/syslog", tok, nil, d); err != nil || status != http.StatusOK {
		p.Error = "The syslog settings could not be read."
	}
	said, problems, notice := p.Error, p.Problems, p.Notice
	p.Tab = "syslog"
	s.loadSystem(tok, p, r)
	if said != "" || len(problems) > 0 {
		p.Error, p.Problems = said, problems
	}
	if notice != "" {
		p.Notice = notice
	}
	return d
}

func (s *Server) syslogPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration. It takes effect when you commit."
	}
	p.Syslog = s.syslogLoad(tok, &p, r)
	s.render(w, http.StatusOK, "syslog.html", p)
}

func (s *Server) syslogPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	in := syslogData{Enabled: r.PostFormValue("enabled") != "", Servers: []syslogServer{}}
	for _, n := range []string{"1", "2"} {
		f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k + n)) }
		v := syslogServer{Address: f("address"), Transport: f("transport"), TrustedCA: f("trusted_ca"), Name: f("name")}
		if v.Address == "" {
			continue
		}
		if port := f("port"); port != "" {
			n, err := strconv.Atoi(port)
			if err != nil {
				p.Error = "The port must be a number from 1 to 65535."
			}
			v.Port = n
		}
		if v.Transport != "tls" {
			v.TrustedCA, v.Name = "", ""
		}
		in.Servers = append(in.Servers, v)
	}
	if p.Error == "" {
		var ans configResult
		status, err := s.API.Do("PUT", "/api/v1/syslog", tok, map[string]any{"enabled": in.Enabled, "servers": in.Servers}, &ans)
		if p.result(status, err, ans) {
			http.Redirect(w, r, "/management/syslog?done=saved", http.StatusSeeOther)
			return
		}
	}
	d := s.syslogLoad(tok, &p, r)
	d.Enabled, d.Servers = in.Enabled, in.Servers
	p.Syslog = d
	s.render(w, http.StatusOK, "syslog.html", p)
}
