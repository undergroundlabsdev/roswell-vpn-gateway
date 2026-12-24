// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strings"
)

// The LDAP tab of Authentication (D279, D281): admins a directory knows, beside the
// gateway's own accounts. Only a superuser sees and sets it.

type ldapRole struct {
	Group string `json:"group"`
	Role  string `json:"role"`
}

type ldapSettings struct {
	Enabled        bool       `json:"enabled"`
	Servers        []string   `json:"servers"`
	Security       string     `json:"security"`
	TrustedCA      string     `json:"trusted_ca"`
	BindDN         string     `json:"bind_dn"`
	BindPassword   string     `json:"bind_password"`
	BaseDN         string     `json:"base_dn"`
	LoginAttribute string     `json:"login_attribute"`
	SecondFactor   bool       `json:"second_factor"`
	NestedGroups   bool       `json:"nested_groups"`
	Roles          []ldapRole `json:"roles"`
}

// ldapTest is what the directory said about one name.
type ldapTest struct {
	apiError
	OK     bool     `json:"ok"`
	Server string   `json:"server"`
	DN     string   `json:"dn"`
	Groups []string `json:"groups"`
	Role   string   `json:"role"`
	Proved bool     `json:"proved"`
	Name   string
}

type ldapData struct {
	apiError
	LDAP       ldapSettings `json:"ldap"`
	TrustedCAs []string     `json:"trusted_cas"`
	Roles      []string     `json:"roles"`
	Test       *ldapTest
	// Forbidden: the admin is not a superuser.
	Forbidden bool
}

// GroupsOf are the groups that give one role, as the field for it holds
// them: one, or several with a semicolon between.
func (d *ldapData) GroupsOf(role string) string {
	var out []string
	for _, r := range d.LDAP.Roles {
		if r.Role == role {
			out = append(out, r.Group)
		}
	}
	return strings.Join(out, "; ")
}

const ldapPath = "/authentication/ldap"

func (s *Server) ldapLoad(tok string, p *page) *ldapData {
	d := &ldapData{}
	status, err := s.API.Do("GET", "/api/v1/authentication/ldap", tok, nil, d)
	switch {
	case status == http.StatusForbidden:
		d.Forbidden = true
	case err != nil || status != http.StatusOK:
		p.Error = "The LDAP settings could not be read."
	}
	if d.LDAP.Security == "" {
		d.LDAP.Security, d.LDAP.LoginAttribute, d.LDAP.SecondFactor = "ldaps", "uid", true
	}
	return d
}

func (s *Server) ldapPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Authentication", "authentication")
	if !ok {
		return
	}
	// The part of the page that is open (D380); the template checks it.
	p.Sub = r.URL.Query().Get("sub")
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.LDAP = s.ldapLoad(tok, &p)
	p.Tab = "ldap"
	s.render(w, http.StatusOK, "ldap.html", p)
}

func (s *Server) ldapPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Authentication", "authentication")
	if !ok {
		return
	}
	// The part of the page that is open (D380); the template checks it.
	p.Sub = r.URL.Query().Get("sub")
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	d := s.ldapLoad(tok, &page{})
	if f("action") == "test" {
		t := &ldapTest{Name: f("test_name")}
		status, err := s.API.Do("POST", "/api/v1/authentication/ldap/test", tok, map[string]string{"name": t.Name, "password": r.PostFormValue("test_password")}, t)
		if err != nil || status != http.StatusOK {
			t.OK = false
			if t.Message == "" {
				t.Message = "The gateway did not answer."
			}
		}
		d.Test = t
		p.LDAP = d
		p.Tab = "ldap"
		s.render(w, http.StatusOK, "ldap.html", p)
		return
	}
	set := ldapSettings{Enabled: f("enabled") == "1", Servers: []string{}, Security: f("security"), TrustedCA: f("trusted_ca"), BindDN: f("bind_dn"),
		BindPassword: r.PostFormValue("bind_password"), BaseDN: f("base_dn"), LoginAttribute: f("login_attribute"), SecondFactor: f("second_factor") != "0", NestedGroups: f("nested_groups") == "1", Roles: []ldapRole{}}
	for _, v := range r.PostForm["servers"] {
		if v = strings.TrimSpace(v); v != "" {
			set.Servers = append(set.Servers, v)
		}
	}
	// A password left empty on an account that has one stays as it is:
	// the placeholder says so to the gateway.
	if set.BindPassword == "" && set.BindDN != "" && d.LDAP.BindPassword != "" && d.LDAP.BindDN == set.BindDN {
		set.BindPassword = redacted
	}
	for _, role := range d.Roles {
		for _, g := range strings.Split(r.PostFormValue("group-"+role), ";") {
			if g = strings.TrimSpace(g); g != "" {
				set.Roles = append(set.Roles, ldapRole{Group: g, Role: role})
			}
		}
	}
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/authentication/ldap", tok, set, &ans)
	if p.result(status, err, ans) {
		http.Redirect(w, r, withSub(ldapPath+"?done=saved", r), http.StatusSeeOther)
		return
	}
	// What was typed stays.
	if set.BindPassword != "" {
		set.BindPassword = d.LDAP.BindPassword
	}
	d.LDAP = set
	p.LDAP = d
	p.Tab = "ldap"
	s.render(w, http.StatusOK, "ldap.html", p)
}
