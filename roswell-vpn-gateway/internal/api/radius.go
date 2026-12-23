// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"errors"
	"net/http"
	"strings"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/radiusauth"
)

// RADIUS for admins through the API (D281): the settings, and a test.

// RADIUSSettings is the settings as the page has them. The shared secret
// is never sent out: a placeholder stands for one that is set.
type RADIUSSettings struct {
	Enabled       bool         `json:"enabled"`
	Servers       []string     `json:"servers"`
	Secret        string       `json:"secret"`
	RoleAttribute string       `json:"role_attribute"` // filter-id | class
	SecondFactor  bool         `json:"second_factor"`
	Roles         []RADIUSRole `json:"roles"`
}

// RADIUSRole gives the admins with one value of the role attribute a role.
type RADIUSRole struct {
	Value string `json:"value"`
	Role  string `json:"role"`
}

// storeAuth saves a candidate whose admin_authentication may have become
// empty, which is then nothing in the file.
func (s *Server) storeAuth(w http.ResponseWriter, r *http.Request, sess *session, c *config.Config) {
	if a := c.AdminAuth; a != nil && a.LDAP == nil && a.RADIUS == nil && a.TACACS == nil {
		c.AdminAuth = nil
	}
	s.store(w, r, sess, c)
}

// secretsLong refuses a secret that is typed and too short (D361), also
// when it is the one that is stored: one is kept with the placeholder
// (D363).
func secretsLong(w http.ResponseWriter, in config.AdminAuth) bool {
	short := (&config.Config{AdminAuth: &in}).ShortTypedSecrets()
	if len(short) > 0 {
		reply(w, http.StatusOK, map[string]any{"saved": false, "problems": short})
	}
	return len(short) == 0
}

func (s *Server) radiusGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	c, pending, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	out := RADIUSSettings{Servers: []string{}, RoleAttribute: config.RADIUSFilterID, SecondFactor: true, Roles: []RADIUSRole{}}
	short := false
	if c.AdminAuth != nil && c.AdminAuth.RADIUS != nil {
		r := c.AdminAuth.RADIUS
		out.Enabled, out.Servers, out.RoleAttribute, out.SecondFactor = r.Enabled, list(r.Servers), r.RoleAttributeOf(), !r.NoSecondFactor
		if r.Secret != "" {
			out.Secret = config.Redacted
		}
		short = config.ShortSecret(r.Secret)
		for _, m := range r.Roles {
			out.Roles = append(out.Roles, RADIUSRole{Value: m.Value, Role: m.Role})
		}
	}
	reply(w, http.StatusOK, map[string]any{"radius": out, "pending": pending, "roles": accounts.Roles, "short_secret": short})
}

func (s *Server) radiusPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	var in RADIUSSettings
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.RADIUS{Enabled: in.Enabled, Servers: in.Servers, Secret: in.Secret, RoleAttribute: in.RoleAttribute, NoSecondFactor: !in.SecondFactor}
	if n.RoleAttribute == config.RADIUSFilterID {
		n.RoleAttribute = ""
	}
	for _, m := range in.Roles {
		n.Roles = append(n.Roles, config.RADIUSRole{Value: strings.TrimSpace(m.Value), Role: m.Role})
	}
	if c.Typed = typed(n.Secret); !secretsLong(w, config.AdminAuth{RADIUS: &n}) {
		return
	}
	// A secret left as the placeholder keeps its present value, for the
	// servers it was entered for (D293).
	if n.Secret == config.Redacted {
		n.Secret = ""
		if c.AdminAuth != nil && c.AdminAuth.RADIUS != nil && c.AdminAuth.RADIUS.SameDestination(&n) {
			n.Secret = c.AdminAuth.RADIUS.Secret
		} else if len(n.Servers) > 0 {
			fail(w, http.StatusUnprocessableEntity, "secret_needed", "type the shared secret again, because the servers changed")
			return
		}
	}
	if c.AdminAuth == nil {
		c.AdminAuth = &config.AdminAuth{}
	}
	c.AdminAuth.RADIUS = &n
	if !n.Enabled && len(n.Servers) == 0 && n.Secret == "" && len(n.Roles) == 0 && n.RoleAttribute == "" && !n.NoSecondFactor {
		c.AdminAuth.RADIUS = nil
	}
	s.storeAuth(w, r, sess, c)
}

// radiusTest asks the servers of the candidate about one name and its
// password: RADIUS has no way to look a name up without one. Nothing is
// changed, and nobody is logged in.
func (s *Server) radiusTest(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if !read(w, r, &req) {
		return
	}
	a, err := s.adminAuth("candidate")
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", err.Error())
		return
	case a.RADIUS == nil || len(a.RADIUS.Servers) == 0 || a.RADIUS.Secret == "":
		reply(w, http.StatusOK, map[string]any{"ok": false, "message": "First, save a server and the shared secret."})
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if name == "" || req.Password == "" {
		reply(w, http.StatusOK, map[string]any{"ok": false, "message": "Give a name and its password."})
		return
	}
	res, why, err := s.askRADIUS(a.RADIUS, name, req.Password)
	out := map[string]any{"ok": err == nil, "server": res.Server, "filter_id": list(res.FilterID), "class": list(res.Class)}
	var un *radiusauth.Unreachable
	switch {
	case errors.As(err, &un):
		out["message"] = "The gateway could not ask the server: " + un.Detail
	case err != nil:
		out["message"] = "The server did not accept the login: " + why
	default:
		role := radiusRole(a.RADIUS, res)
		out["role"] = role
		if role == "" {
			out["message"] = "The server accepted the login, but with no value of the role attribute that gives a role. This admin cannot log in."
		}
		if acct, gerr := s.Accounts.Get(name); gerr == nil && acct.Source == "" {
			out["message"] = "The gateway has its own account with the name " + name + ". The gateway uses that account at login and does not ask the server."
		}
	}
	reply(w, http.StatusOK, out)
}
