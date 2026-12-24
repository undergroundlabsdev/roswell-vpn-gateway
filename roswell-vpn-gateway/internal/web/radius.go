// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
)

// The RADIUS tab of Authentication (D281). Only a superuser sees and sets it.

// valueRole gives the admins with one value of a role attribute a role
// (RADIUS and TACACS+).
type valueRole struct {
	Value string `json:"value"`
	Role  string `json:"role"`
}

// newSecret makes a shared secret: 192 random bits, as characters every
// server takes.
func newSecret() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// valuesOf are the values that give one role, as the field for it holds
// them: one, or several with a semicolon between.
func valuesOf(roles []valueRole, role string) string {
	var out []string
	for _, r := range roles {
		if r.Role == role {
			out = append(out, r.Value)
		}
	}
	return strings.Join(out, "; ")
}

// valuesFrom reads the fields back.
func valuesFrom(r *http.Request, roles []string) []valueRole {
	out := []valueRole{}
	for _, role := range roles {
		for _, v := range strings.Split(r.PostFormValue("value-"+role), ";") {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, valueRole{Value: v, Role: role})
			}
		}
	}
	return out
}

type radiusSettings struct {
	Enabled       bool        `json:"enabled"`
	Servers       []string    `json:"servers"`
	Secret        string      `json:"secret"`
	RoleAttribute string      `json:"role_attribute"`
	SecondFactor  bool        `json:"second_factor"`
	Roles         []valueRole `json:"roles"`
}

type radiusTest struct {
	apiError
	OK       bool     `json:"ok"`
	Server   string   `json:"server"`
	FilterID []string `json:"filter_id"`
	Class    []string `json:"class"`
	Role     string   `json:"role"`
	Name     string
}

type radiusData struct {
	apiError
	RADIUS    radiusSettings `json:"radius"`
	Roles     []string       `json:"roles"`
	Test      *radiusTest
	Forbidden bool
	// Short: the stored secret is shorter than a new one may be. Made is one
	// the gateway just made, shown until it is saved (D361).
	Short bool   `json:"short_secret"`
	Made  string `json:"-"`
}

func (d *radiusData) ValuesOf(role string) string { return valuesOf(d.RADIUS.Roles, role) }

const radiusPath = "/authentication/radius"

func (s *Server) radiusLoad(tok string, p *page) *radiusData {
	d := &radiusData{}
	status, err := s.API.Do("GET", "/api/v1/authentication/radius", tok, nil, d)
	switch {
	case status == http.StatusForbidden:
		d.Forbidden = true
	case err != nil || status != http.StatusOK:
		p.Error = "The RADIUS settings could not be read."
	}
	if d.RADIUS.RoleAttribute == "" {
		d.RADIUS.RoleAttribute, d.RADIUS.SecondFactor = "filter-id", true
	}
	return d
}

func (s *Server) radiusPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Authentication", "authentication")
	if !ok {
		return
	}
	// The part of the page that is open (D380); the template checks it.
	p.Sub = r.URL.Query().Get("sub")
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.RADIUS, p.Tab = s.radiusLoad(tok, &p), "radius"
	s.render(w, http.StatusOK, "radius.html", p)
}

func (s *Server) radiusPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Authentication", "authentication")
	if !ok {
		return
	}
	// The part of the page that is open (D380); the template checks it.
	p.Sub = r.URL.Query().Get("sub")
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	d := s.radiusLoad(tok, &page{})
	p.Tab = "radius"
	if f("action") == "test" {
		t := &radiusTest{Name: f("test_name")}
		status, err := s.API.Do("POST", "/api/v1/authentication/radius/test", tok, map[string]string{"name": t.Name, "password": r.PostFormValue("test_password")}, t)
		if err != nil || status != http.StatusOK {
			t.OK = false
			if t.Message == "" {
				t.Message = "The gateway did not answer."
			}
		}
		d.Test, p.RADIUS = t, d
		s.render(w, http.StatusOK, "radius.html", p)
		return
	}
	set := radiusSettings{Enabled: f("enabled") == "1", Servers: []string{}, Secret: r.PostFormValue("secret"), RoleAttribute: f("role_attribute"),
		SecondFactor: f("second_factor") != "0", Roles: valuesFrom(r, d.Roles)}
	for _, v := range r.PostForm["servers"] {
		if v = strings.TrimSpace(v); v != "" {
			set.Servers = append(set.Servers, v)
		}
	}
	if f("action") == "generate" {
		// Shown in the field, with what was typed beside it: nothing is
		// saved yet.
		d.Made = newSecret()
		set.Secret = d.RADIUS.Secret
		d.RADIUS, p.RADIUS = set, d
		s.render(w, http.StatusOK, "radius.html", p)
		return
	}
	// A secret left empty where one is set stays as it is.
	if set.Secret == "" && d.RADIUS.Secret != "" {
		set.Secret = redacted
	}
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/authentication/radius", tok, set, &ans)
	if p.result(status, err, ans) {
		http.Redirect(w, r, withSub(radiusPath+"?done=saved", r), http.StatusSeeOther)
		return
	}
	set.Secret = d.RADIUS.Secret
	d.RADIUS, p.RADIUS = set, d
	s.render(w, http.StatusOK, "radius.html", p)
}
