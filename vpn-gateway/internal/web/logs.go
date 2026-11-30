// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strings"
)

// logsData is the Logs page (D319): the audit record, an IKE daemon's log
// and the system's, on the gateway chosen with Gateway.
type logsData struct {
	Gateway string
	// The form: how many lines, a text to look for, and for the IKE log
	// an Outside interface or a VPN Connection.
	Lines, Contains, Interface, VPN string
	Outsides, VPNs                  []string
	Ran                             bool
	Command, Output                 string
}

var logTabs = map[string]string{"audit": "audit-log", "ike": "ike-log", "system": "system-log"}

func (s *Server) logsIndex(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/logs/audit", http.StatusSeeOther)
}

// logsPage shows a log at once: reading one changes nothing.
func (s *Server) logsPage(w http.ResponseWriter, r *http.Request) {
	tab := r.PathValue("log")
	tool := logTabs[tab]
	if tool == "" {
		http.NotFound(w, r)
		return
	}
	tok, p, ok := s.authed(w, r, "Logs", "logs")
	if !ok {
		return
	}
	p.Over = s.loadOverview(tok)
	p.Pending = p.Over.Pending
	p.Tab = tab
	q := r.URL.Query()
	d := &logsData{Gateway: diagGateway(&p), Lines: strings.TrimSpace(q.Get("lines")), Contains: q.Get("contains"),
		Interface: q.Get("interface"), VPN: q.Get("vpn")}
	if d.Lines == "" {
		d.Lines = "200"
	}
	body := map[string]any{}
	if n := diagNumber(&p, d.Lines, "The number of lines"); n > 0 {
		body["lines"] = n
	}
	if d.Contains != "" {
		body["contains"] = d.Contains
	}
	if tab == "ike" {
		if ans, ok := s.diagCall(tok, "choices", nil, &p); ok {
			d.VPNs = ans.Result.VPNs
			for _, in := range ans.Result.Interfaces {
				if strings.HasPrefix(in.Label, "OUT-") {
					d.Outsides = append(d.Outsides, in.Label)
				}
			}
		}
		switch {
		case d.VPN != "":
			body["vpn"] = d.VPN
		case d.Interface != "":
			body["interface"] = d.Interface
		case len(d.Outsides) > 0:
			d.Interface = d.Outsides[0]
			body["interface"] = d.Interface
		}
	}
	if p.Error == "" && (tab != "ike" || body["vpn"] != nil || body["interface"] != nil) {
		if ans, ok := s.diagCall(tok, tool, body, &p); ok {
			d.Ran, d.Command, d.Output = true, ans.Result.Command, ans.Result.Output
		}
	}
	p.Logs = d
	s.render(w, http.StatusOK, "logs.html", p)
}
