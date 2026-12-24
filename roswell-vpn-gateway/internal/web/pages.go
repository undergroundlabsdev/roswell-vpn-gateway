// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strings"
)

// authed is the start of every page behind the login: the session, and a
// page already filled with who is logged in.
func (s *Server) authed(w http.ResponseWriter, r *http.Request, title, section string) (string, page, bool) {
	tok, who, ok := s.session(w, r)
	if !ok {
		return "", page{}, false
	}
	p := page{Title: title, Section: section, User: who.Name, Role: who.Role, Theme: who.Theme, External: who.Source != "", Source: who.Source, CSRF: s.csrf(tok), CanWrite: canWrite(who.Role)}
	p.Over = s.loadOverview(tok)
	if r.Method == http.MethodGet {
		p.Here = r.URL.RequestURI()
	} else {
		p.Here = r.URL.Path
	}
	p.Pending, p.Seen = p.Over.Pending, p.Over.CandidateRevision
	return tok, p, true
}

// action is authed for a form: the form token must be this session's.
func (s *Server) action(w http.ResponseWriter, r *http.Request, title, section string) (string, page, bool) {
	tok, p, ok := s.authed(w, r, title, section)
	if !ok {
		return "", p, false
	}
	if !s.csrfOK(r, tok) {
		http.Error(w, "This form is expired. Go back and reload the page. Then try again.", http.StatusForbidden)
		return "", p, false
	}
	// The page that is shown next was made from the same candidate, as far
	// as the admin knows.
	if n := seenOf(r); n > 0 {
		p.Seen = n
	}
	return withSeen(tok, p.Seen), p, true
}

// joinPorts shows on each port what the configuration has for its label.
func joinPorts(p *page) {
	p.LabelChoices = labelChoices(len(p.PortList))
	for i := range p.PortList {
		pt := &p.PortList[i]
		pt.Where = where(pt.Instance)
		switch {
		case pt.Label == "":
			pt.VR = ""
		case strings.HasPrefix(pt.Instance, "VR-OUT-"):
			pt.VR = "Outside"
		case pt.Instance == "VR-HOLD" || pt.Instance == "default" || pt.Instance == "" || pt.Instance == "?":
			pt.VR = "at the next commit"
		default:
			pt.VR = pt.Instance
		}
		if p.Net == nil {
			continue
		}
		for _, in := range p.Net.Interfaces {
			if in.Label == pt.Label {
				pt.IsConfigured, pt.Configured, pt.Comment, pt.Tags = true, in.Addresses, in.Comment, in.Tags
			}
		}
	}
}

func (s *Server) fillPorts(tok string, p *page) {
	var ans struct {
		apiError
		Ports   []port
		Waiting map[string]string
		VLANs   []string `json:"waiting_vlans"`
	}
	status, err := s.API.Do("GET", "/api/v1/ports", tok, nil, &ans)
	switch {
	case err != nil:
		p.Error = "The interfaces could not be read."
	case status != http.StatusOK:
		p.Error = ans.Message
	default:
		p.PortList, p.Waiting, p.WaitingVLANs = ans.Ports, ans.Waiting, ans.VLANs
	}
}

func (s *Server) interfaces(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Interfaces", "interfaces")
	if !ok {
		return
	}
	p.Notice = map[string]string{"saved": "The change is saved to the candidate configuration.", "deleted": "The interface is removed from the candidate configuration.",
		"label":   "The label is set. It takes effect at the next commit.",
		"unused":  "The interface is now unused. This change takes effect at the next commit.",
		"vlan":    "The VLAN is removed.",
		"freed":   "The interface is removed from the candidate configuration. After the commit, the interface is unused and its label is free.",
		"labeled": "The label is set. The other changes are saved to the candidate configuration. The label and the other changes take effect at the next commit."}[r.URL.Query().Get("done")]
	s.fillPorts(tok, &p)
	p.Net = s.loadNet(tok, &p)
	joinPorts(&p)
	// The management interfaces are set under System, Management (D184).
	shown, onPort := p.PortList[:0:0], map[string]bool{}
	for _, pt := range p.PortList {
		if !isMgmtLabel(pt.Label) {
			shown = append(shown, pt)
			onPort[pt.Label] = true
		}
	}
	p.PortList = shown
	// The ports are this gateway's hardware: with the other member chosen
	// the list is what that member has for each label.
	if p.Over.Other() != nil {
		p.PortList, onPort = nil, map[string]bool{}
	}
	if p.Net != nil {
		for _, in := range p.Net.Interfaces {
			if !onPort[in.Label] {
				p.Net.Elsewhere = append(p.Net.Elsewhere, in)
			}
		}
		// Narrowed to a tag (D203): only what carries it.
		if only := r.URL.Query().Get("tag"); only != "" {
			p.Net.Only = only
			ports, rest := p.PortList[:0:0], p.Net.Elsewhere[:0:0]
			for _, pt := range p.PortList {
				if has(pt.Tags, only) {
					ports = append(ports, pt)
				}
			}
			for _, in := range p.Net.Elsewhere {
				if has(in.Tags, only) {
					rest = append(rest, in)
				}
			}
			p.PortList, p.Net.Elsewhere = ports, rest
		}
	}
	p.FilterPath = "/interfaces"
	if p.Query = strings.TrimSpace(r.URL.Query().Get("q")); p.Query != "" {
		p.PortList = found(p.PortList, p.Query)
		if p.Net != nil {
			p.Net.Elsewhere = found(p.Net.Elsewhere, p.Query)
		}
	}
	s.render(w, http.StatusOK, "interfaces.html", p)
}

// isMgmtLabel reports whether a label is that of a management interface.
func isMgmtLabel(label string) bool { return label == "Mgmt" || strings.HasPrefix(label, "Mgmt-") }

// setPortLabel gives a port a label, or with an empty label clears the one
// it carries. It returns what to tell the admin when it is refused.
func (s *Server) setPortLabel(tok, device, was, label string) string {
	var ans apiError
	body := map[string]string{"label": label, "device": device}
	if label == "" {
		body = map[string]string{"label": was, "device": ""}
	}
	status, err := s.API.Do("POST", "/api/v1/labels", tok, body, &ans)
	switch {
	case err != nil:
		return "The label could not be set."
	case status != http.StatusOK:
		return ans.Message
	}
	return ""
}

func (s *Server) fillConfig(tok string, p *page) {
	var ans struct {
		apiError
		Text     string
		Pending  bool
		Revision int
	}
	status, err := s.API.Do("GET", "/api/v1/config/candidate", tok, nil, &ans)
	switch {
	case err != nil:
		p.Error = "The configuration could not be read."
	case status != http.StatusOK:
		p.Error = ans.Message
	default:
		p.Text, p.Pending, p.Seen = ans.Text, ans.Pending, ans.Revision
	}
}

func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Configuration", "config")
	if !ok {
		return
	}
	s.fillConfig(tok, &p)
	s.render(w, http.StatusOK, "config.html", p)
}

type configResult struct {
	apiError
	Saved    bool
	OK       bool `json:"ok"`
	Problems []string
	Report   []string
	// ConfirmSeconds is set when the commit is on trial.
	ConfirmSeconds int `json:"confirm_seconds"`
}

func (s *Server) configPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Configuration", "config")
	if !ok {
		return
	}
	text := strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n")
	act := r.PostFormValue("action")
	failed := func(status int, err error, ans configResult) bool {
		if err != nil {
			p.Error = "The gateway did not answer."
			return true
		}
		if status != http.StatusOK {
			p.Error = ans.Message
			return true
		}
		return false
	}
	switch act {
	case "discard":
		var ans configResult
		status, err := s.API.Do("POST", "/api/v1/config/discard", tok, map[string]string{}, &ans)
		if !failed(status, err, ans) {
			p.Notice = "The candidate configuration was discarded."
		}
		s.fillConfig(tok, &p)
	case "save", "commit":
		var ans configResult
		status, err := s.API.Do("PUT", "/api/v1/config/candidate", tok, map[string]string{"text": text, "password": r.PostFormValue("password")}, &ans)
		p.Text, p.Pending = text, true
		if ans.Error == "password" {
			p.AskPassword = "/config"
		}
		if failed(status, err, ans) {
			if ans.Error == "changed" {
				p.Error += ". The text that you typed is still below. If you save it again, it replaces the other change"
			}
			break
		}
		p.Problems = ans.Problems
		if !ans.Saved {
			// Not a configuration at all: what the admin typed stays on the
			// page so that it can be corrected.
			break
		}
		if act == "save" || len(ans.Problems) > 0 {
			if len(ans.Problems) == 0 {
				p.Notice = "The text is saved as the candidate configuration. It is valid. It takes effect when you commit."
			}
			s.fillConfig(tok, &p)
			break
		}
		var c configResult
		status, err = s.API.Do("POST", "/api/v1/config/commit", tok, map[string]string{}, &c)
		if !failed(status, err, c) {
			if c.OK {
				p.Report = c.Report
				if p.Report == nil {
					p.Report = []string{"No change was necessary."}
				}
			} else {
				p.Error, p.Problems = c.Message, c.Problems
			}
		}
		s.fillConfig(tok, &p)
	default:
		p.Error = "The action is not known."
		s.fillConfig(tok, &p)
	}
	s.render(w, http.StatusOK, "config.html", p)
}
