// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strings"
)

// The TACACS+ tab of Authentication (D299). Only a superuser sees and sets it.

type tacacsSettings struct {
	Enabled       bool        `json:"enabled"`
	Servers       []string    `json:"servers"`
	Secret        string      `json:"secret"`
	Service       string      `json:"service"`
	RoleAttribute string      `json:"role_attribute"`
	SecondFactor  bool        `json:"second_factor"`
	Accounting    bool        `json:"accounting"`
	Roles         []valueRole `json:"roles"`
}

type tacacsTest struct {
	apiError
	OK         bool     `json:"ok"`
	Server     string   `json:"server"`
	Authorized bool     `json:"authorized"`
	Attributes []string `json:"attributes"`
	Role       string   `json:"role"`
	Name       string
}

type tacacsData struct {
	apiError
	TACACS    tacacsSettings `json:"tacacs"`
	Roles     []string       `json:"roles"`
	Test      *tacacsTest
	Forbidden bool
	// Short: the stored key is shorter than a new one may be. Made is one
	// the gateway just made, shown until it is saved (D361).
	Short bool   `json:"short_secret"`
	Made  string `json:"-"`
}

func (d *tacacsData) ValuesOf(role string) string { return valuesOf(d.TACACS.Roles, role) }

const tacacsPath = "/authentication/tacacs"

func (s *Server) tacacsLoad(tok string, p *page) *tacacsData {
	d := &tacacsData{}
	status, err := s.API.Do("GET", "/api/v1/authentication/tacacs", tok, nil, d)
	switch {
	case status == http.StatusForbidden:
		d.Forbidden = true
	case err != nil || status != http.StatusOK:
		p.Error = "The TACACS+ settings could not be read."
	}
	if d.TACACS.Service == "" {
		d.TACACS.Service, d.TACACS.RoleAttribute, d.TACACS.SecondFactor = "shell", "priv-lvl", true
	}
	return d
}

func (s *Server) tacacsPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Authentication", "authentication")
	if !ok {
		return
	}
	// The part of the page that is open (D380); the template checks it.
	p.Sub = r.URL.Query().Get("sub")
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.TACACS, p.Tab = s.tacacsLoad(tok, &p), "tacacs"
	s.render(w, http.StatusOK, "tacacs.html", p)
}

func (s *Server) tacacsPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Authentication", "authentication")
	if !ok {
		return
	}
	// The part of the page that is open (D380); the template checks it.
	p.Sub = r.URL.Query().Get("sub")
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	d := s.tacacsLoad(tok, &page{})
	p.Tab = "tacacs"
	if f("action") == "test" {
		t := &tacacsTest{Name: f("test_name")}
		status, err := s.API.Do("POST", "/api/v1/authentication/tacacs/test", tok, map[string]string{"name": t.Name, "password": r.PostFormValue("test_password")}, t)
		if err != nil || status != http.StatusOK {
			t.OK = false
			if t.Message == "" {
				t.Message = "The gateway did not answer."
			}
		}
		d.Test, p.TACACS = t, d
		s.render(w, http.StatusOK, "tacacs.html", p)
		return
	}
	set := tacacsSettings{Enabled: f("enabled") == "1", Servers: []string{}, Secret: r.PostFormValue("secret"), Service: f("service"),
		RoleAttribute: f("role_attribute"), SecondFactor: f("second_factor") != "0", Accounting: f("accounting") == "1", Roles: valuesFrom(r, d.Roles)}
	for _, v := range r.PostForm["servers"] {
		if v = strings.TrimSpace(v); v != "" {
			set.Servers = append(set.Servers, v)
		}
	}
	if f("action") == "generate" {
		// Shown in the field, with what was typed beside it: nothing is
		// saved yet.
		d.Made = newSecret()
		set.Secret = d.TACACS.Secret
		d.TACACS, p.TACACS = set, d
		s.render(w, http.StatusOK, "tacacs.html", p)
		return
	}
	// A key left empty where one is set stays as it is.
	if set.Secret == "" && d.TACACS.Secret != "" {
		set.Secret = redacted
	}
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/authentication/tacacs", tok, set, &ans)
	if p.result(status, err, ans) {
		http.Redirect(w, r, withSub(tacacsPath+"?done=saved", r), http.StatusSeeOther)
		return
	}
	set.Secret = d.TACACS.Secret
	d.TACACS, p.TACACS = set, d
	s.render(w, http.StatusOK, "tacacs.html", p)
}
