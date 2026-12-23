// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/tacacsauth"
)

// TACACS+ for admins through the API (D299): the settings, a test, and
// the login step.

// TACACSSettings is the settings as the page has them. The shared key is
// never sent out: a placeholder stands for one that is set.
type TACACSSettings struct {
	Enabled       bool         `json:"enabled"`
	Servers       []string     `json:"servers"`
	Secret        string       `json:"secret"`
	Service       string       `json:"service"`
	RoleAttribute string       `json:"role_attribute"`
	SecondFactor  bool         `json:"second_factor"`
	Accounting    bool         `json:"accounting"`
	Roles         []RADIUSRole `json:"roles"`
}

// TACACS asks a TACACS+ server about an admin; tests replace it.
type TACACS func(s tacacsauth.Settings, name, password, remAddr string) (tacacsauth.Result, string, error)

// tacacsPort is the port field of every packet: where on the gateway the
// admin logs in.
const tacacsPort = "web"

func tacacsSettings(t *control.TACACSAuth) tacacsauth.Settings {
	return tacacsauth.Settings{Servers: t.Servers, Secret: t.Secret, Service: t.Service, Port: tacacsPort, Timeout: 5 * time.Second}
}

func (s *Server) askTACACS(t *control.TACACSAuth, name, password, remAddr string) (tacacsauth.Result, string, error) {
	check := s.TACACS
	if check == nil {
		check = tacacsauth.Check
	}
	return check(tacacsSettings(t), name, password, remAddr)
}

func tacacsRole(t *control.TACACSAuth, res tacacsauth.Result) string {
	c := config.TACACS{}
	for _, m := range t.Roles {
		c.Roles = append(c.Roles, config.RADIUSRole{Value: m.Value, Role: m.Role})
	}
	return c.RoleOf(res.Values(t.RoleAttribute))
}

func (s *Server) tacacsGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	c, pending, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	out := TACACSSettings{Servers: []string{}, Service: config.TACACSService, RoleAttribute: config.TACACSRoleAttribute, SecondFactor: true, Roles: []RADIUSRole{}}
	short := false
	if c.AdminAuth != nil && c.AdminAuth.TACACS != nil {
		t := c.AdminAuth.TACACS
		out.Enabled, out.Servers, out.Service, out.RoleAttribute = t.Enabled, list(t.Servers), t.ServiceOf(), t.RoleAttributeOf()
		out.SecondFactor, out.Accounting = !t.NoSecondFactor, t.Accounting
		if t.Secret != "" {
			out.Secret = config.Redacted
		}
		short = config.ShortSecret(t.Secret)
		for _, m := range t.Roles {
			out.Roles = append(out.Roles, RADIUSRole{Value: m.Value, Role: m.Role})
		}
	}
	reply(w, http.StatusOK, map[string]any{"tacacs": out, "pending": pending, "roles": accounts.Roles, "short_secret": short})
}

func (s *Server) tacacsPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	var in TACACSSettings
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.TACACS{Enabled: in.Enabled, Servers: in.Servers, Secret: in.Secret, Service: strings.TrimSpace(in.Service),
		RoleAttribute: strings.TrimSpace(in.RoleAttribute), NoSecondFactor: !in.SecondFactor, Accounting: in.Accounting}
	if n.Service == config.TACACSService {
		n.Service = ""
	}
	if n.RoleAttribute == config.TACACSRoleAttribute {
		n.RoleAttribute = ""
	}
	for _, m := range in.Roles {
		n.Roles = append(n.Roles, config.RADIUSRole{Value: strings.TrimSpace(m.Value), Role: m.Role})
	}
	if c.Typed = typed(n.Secret); !secretsLong(w, config.AdminAuth{TACACS: &n}) {
		return
	}
	// A key left as the placeholder keeps its present value, for the
	// servers it was entered for (D293).
	if n.Secret == config.Redacted {
		n.Secret = ""
		if c.AdminAuth != nil && c.AdminAuth.TACACS != nil && c.AdminAuth.TACACS.SameDestination(&n) {
			n.Secret = c.AdminAuth.TACACS.Secret
		} else if len(n.Servers) > 0 {
			fail(w, http.StatusUnprocessableEntity, "secret_needed", "type the shared key again, because the servers changed")
			return
		}
	}
	if c.AdminAuth == nil {
		c.AdminAuth = &config.AdminAuth{}
	}
	c.AdminAuth.TACACS = &n
	if !n.Enabled && len(n.Servers) == 0 && n.Secret == "" && len(n.Roles) == 0 && n.Service == "" && n.RoleAttribute == "" && !n.NoSecondFactor && !n.Accounting {
		c.AdminAuth.TACACS = nil
	}
	s.storeAuth(w, r, sess, c)
}

// tacacsTest asks the servers of the candidate about one name and its
// password, as a login would. Nothing is changed, and nobody is logged in.
func (s *Server) tacacsTest(w http.ResponseWriter, r *http.Request, sess *session) {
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
	case a.TACACS == nil || len(a.TACACS.Servers) == 0 || a.TACACS.Secret == "":
		reply(w, http.StatusOK, map[string]any{"ok": false, "message": "First, save a server and the shared key."})
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if name == "" || req.Password == "" {
		reply(w, http.StatusOK, map[string]any{"ok": false, "message": "Give a name and its password."})
		return
	}
	res, why, err := s.askTACACS(a.TACACS, name, req.Password, sess.from)
	out := map[string]any{"ok": err == nil, "server": res.Server, "authorized": res.Authorized, "attributes": list(res.Attributes)}
	var un *tacacsauth.Unreachable
	switch {
	case errors.As(err, &un):
		out["message"] = "The gateway could not ask the server: " + un.Detail
	case err != nil:
		out["message"] = "The server did not accept the login: " + why
	default:
		role := tacacsRole(a.TACACS, res)
		out["role"] = role
		switch {
		case !res.Authorized:
			out["message"] = "The server accepted the password, but it does not let the admin use the service " + a.TACACS.Service + ". This admin cannot log in."
		case role == "":
			out["message"] = "The server accepted the login, but with no value of " + a.TACACS.RoleAttribute + " that gives a role. This admin cannot log in."
		}
		if acct, gerr := s.Accounts.Get(name); gerr == nil && acct.Source == "" {
			out["message"] = "The gateway has its own account with the name " + name + ". The gateway uses that account at login and does not ask the server."
		}
	}
	reply(w, http.StatusOK, out)
}
