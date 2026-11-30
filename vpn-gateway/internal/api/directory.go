// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/ldapauth"
	"roswell-vpn-gateway/internal/radiusauth"
	"roswell-vpn-gateway/internal/tacacsauth"
)

// Admins a directory knows (SPEC §9, D279). An account of the gateway's
// own always comes first: a name that has one is checked here and never
// asked of the directory, so the gateway can be administered while no
// server answers. Any other name is asked of the directory, which proves
// the password and says which groups the admin is in; the groups give the
// role. Such an admin gets an account here without a password, for the
// role of the last login and the gateway's own second factor.

// Directory is how a name and a password are asked of a directory; tests
// replace it.
type Directory func(s ldapauth.Settings, name, password string, prove bool) (ldapauth.Result, string, error)

// adminAuth returns the settings in force (or, for the test on a settings
// page, the candidate's): where admins are known beside the gateway.
func (s *Server) adminAuth(which string) (control.AdminAuth, error) {
	var a control.AdminAuth
	resp, err := s.Backend(control.Request{Op: control.OpAdminAuth, Which: which})
	if err != nil {
		return a, err
	}
	if resp.Error != "" {
		return a, errors.New(resp.Error)
	}
	err = json.Unmarshal([]byte(resp.Text), &a)
	return a, err
}

// directory is adminAuth's LDAP directory, nil when none is asked.
func (s *Server) directory(which string) (*control.LDAPAuth, error) {
	a, err := s.adminAuth(which)
	return a.LDAP, err
}

func ldapSettings(l *control.LDAPAuth) ldapauth.Settings {
	set := ldapauth.Settings{StartTLS: l.StartTLS, CA: l.CA, BindDN: l.BindDN, BindPassword: l.BindPassword, BaseDN: l.BaseDN,
		LoginAttribute: l.LoginAttribute, NestedGroups: l.NestedGroups, Timeout: 8 * time.Second}
	c := config.LDAP{Security: config.LDAPS}
	if l.StartTLS {
		c.Security = config.LDAPStartTLS
	}
	for _, srv := range l.Servers {
		addr, host := c.Address(srv)
		set.Servers = append(set.Servers, ldapauth.Server{Address: addr, Name: host})
	}
	return set
}

func roleOf(l *control.LDAPAuth, groups []string) string {
	c := config.LDAP{}
	for _, r := range l.Roles {
		c.Roles = append(c.Roles, config.LDAPRole{Group: r.Group, Role: r.Role})
	}
	return c.LDAPRoleOf(groups)
}

func (s *Server) askDirectory(l *control.LDAPAuth, name, password string, prove bool) (ldapauth.Result, string, error) {
	check := s.Directory
	if check == nil {
		check = ldapauth.Check
	}
	return check(ldapSettings(l), name, password, prove)
}

// Names nobody has an account for are counted in s.limits().guesses, so
// that the gateway is no way around a lockout to guess a directory's
// passwords. A full table forgets the names that are not locked first
// (M4, D296): filling it with new names does not unlock one.
func (s *Server) guessLocked(name string) bool {
	return s.limits().guesses.Locked(name, s.now())
}

func (s *Server) guessFailed(name string) {
	s.limits().guesses.Failed(name, s.now())
}

// RADIUS asks a RADIUS server about an admin; tests replace it.
type RADIUS func(s radiusauth.Settings, name, password string) (radiusauth.Result, string, error)

func (s *Server) askRADIUS(r *control.RADIUSAuth, name, password string) (radiusauth.Result, string, error) {
	check := s.RADIUS
	if check == nil {
		check = radiusauth.Check
	}
	return check(radiusauth.Settings{Servers: r.Servers, Secret: r.Secret, NASIdentifier: r.NAS}, name, password)
}

func radiusRole(r *control.RADIUSAuth, res radiusauth.Result) string {
	c := config.RADIUS{}
	for _, m := range r.Roles {
		c.Roles = append(c.Roles, config.RADIUSRole{Value: m.Value, Role: m.Role})
	}
	if r.RoleAttribute == config.RADIUSClass {
		return c.RoleOf(res.Class)
	}
	return c.RoleOf(res.FilterID)
}

// external is what one source outside the gateway said about a login.
type external struct {
	source string
	// role is set when the name and the password were accepted and give
	// one. refused says why not; down, that the source could not be asked.
	role, refused, down string
	who                 string // for the log: the entry, the server
	noSecondFactor      bool
}

// loginExternal is the first step of a login for a name the gateway has no
// account of its own for. The sources are asked in a fixed order, the
// directory, then RADIUS, then TACACS+, and the first that accepts the name and the
// password and gives a role is the one. had is the account there is from an
// earlier login of that admin, if any.
func (s *Server) loginExternal(w http.ResponseWriter, a control.AdminAuth, name, password string, had *accounts.Account, from, key string) {
	name = strings.ToLower(strings.TrimSpace(name))
	if (had != nil && !had.Locked.IsZero()) || s.guessLocked(name) {
		loginError(w, accounts.ErrLocked)
		return
	}
	if !accounts.ExternalName(name) {
		loginError(w, accounts.ErrLogin)
		return
	}
	var said []external
	if l := a.LDAP; l != nil {
		e := external{source: accounts.SourceLDAP, noSecondFactor: l.NoSecondFactor}
		res, why, err := s.askDirectory(l, name, password, true)
		var un *ldapauth.Unreachable
		switch {
		case errors.As(err, &un):
			e.down = un.Detail
		case err != nil:
			e.refused = why
		default:
			e.who = res.DN + " on " + res.Server
			if e.role = roleOf(l, res.Groups); e.role == "" {
				e.refused = res.DN + " is in no group that gives a role"
			}
		}
		said = append(said, e)
	}
	if r := a.RADIUS; r != nil && !accepted(said) {
		e := external{source: accounts.SourceRADIUS, noSecondFactor: r.NoSecondFactor}
		res, why, err := s.askRADIUS(r, name, password)
		var un *radiusauth.Unreachable
		switch {
		case errors.As(err, &un):
			e.down = un.Detail
		case err != nil:
			e.refused = why
		default:
			e.who = res.Server
			if e.role = radiusRole(r, res); e.role == "" {
				e.refused = "accepted by " + res.Server + ", with no value of the role attribute that gives a role"
			}
		}
		said = append(said, e)
	}
	if t := a.TACACS; t != nil && !accepted(said) {
		e := external{source: accounts.SourceTACACS, noSecondFactor: t.NoSecondFactor}
		res, why, err := s.askTACACS(t, name, password, from)
		var un *tacacsauth.Unreachable
		switch {
		case errors.As(err, &un):
			e.down = un.Detail
		case err != nil:
			e.refused = why
		default:
			e.who = res.Server
			if e.role = tacacsRole(t, res); e.role == "" {
				e.refused = "accepted by " + res.Server + ", with no value of " + t.RoleAttribute + " that gives a role"
				if !res.Authorized {
					e.refused = "accepted by " + res.Server + ": " + why
				}
			}
		}
		said = append(said, e)
	}
	var ok *external
	refused := false
	for i := range said {
		e := &said[i]
		switch {
		case e.role != "":
			if ok == nil {
				ok = e
			}
		case e.down != "":
			log.Printf("login of %q from %s: %s cannot be asked: %s", oneLine(name), from, sourceName(e.source), oneLine(e.down))
		default:
			refused = true
			audit(name, from, "login refused by %s: %s", sourceName(e.source), e.refused)
		}
	}
	switch {
	case ok != nil:
	case refused:
		// Counted once: against the account there is for the admin, which
		// a superuser can delete to let the admin in again, or here.
		if had != nil {
			s.Accounts.ExternalFailed(name)
		} else {
			s.guessFailed(name)
		}
		s.sourceFailed(key)
		loginError(w, accounts.ErrLogin)
		return
	default:
		fail(w, http.StatusServiceUnavailable, "directory", "The server that knows this name does not answer. An account of the gateway's own still works.")
		return
	}
	acct, err := s.Accounts.External(name, ok.role, ok.source)
	if err != nil {
		audit(name, from, "login refused: %v", err)
		loginError(w, accounts.ErrLogin)
		return
	}
	if had != nil && had.Role != ok.role {
		audit(name, from, "%s now gives the role %s (was %s)", sourceName(ok.source), ok.role, had.Role)
		s.endSessions(name)
	}
	now := s.now()
	sess := &session{name: acct.Name, role: acct.Role, created: now, seen: now, source: ok.source, checked: now, from: from, limitKey: key}
	out := loginReply{Name: acct.Name, Role: acct.Role}
	if ok.noSecondFactor {
		s.Accounts.LoginDone(name)
	} else if out, err = s.secondStep(sess, acct); err != nil {
		loginError(w, err)
		return
	}
	if out.Token, err = s.put(sess); err != nil {
		loginError(w, err)
		return
	}
	if ok.noSecondFactor {
		s.loggedIn(sess)
	}
	audit(name, from, "login: accepted by %s (%s), role %s", sourceName(ok.source), ok.who, ok.role)
	reply(w, http.StatusOK, out)
}

// accepted reports whether a source asked so far gave a role.
func accepted(said []external) bool {
	for _, e := range said {
		if e.role != "" {
			return true
		}
	}
	return false
}

func sourceName(source string) string {
	return map[string]string{accounts.SourceLDAP: "the directory", accounts.SourceRADIUS: "RADIUS", accounts.SourceTACACS: "TACACS+"}[source]
}

// RecheckEvery is how often a directory is asked whether the admins that
// are logged in are still its admins (D280).
const RecheckEvery = 5 * time.Minute

// Recheck asks the directory about every admin of its that is logged in
// and was not asked about for RecheckEvery: one that is gone from it, or
// from every group that gives a role, or whose role changed, is logged
// out. A directory that cannot be asked ends nobody's session: it may be
// the reason the admin is on the gateway.
func (s *Server) Recheck() {
	now := s.now()
	s.mu.Lock()
	due := map[string]string{}
	for _, sess := range s.sessions {
		if sess.source == accounts.SourceLDAP && now.Sub(sess.checked) >= RecheckEvery {
			due[sess.name] = sess.role
		}
	}
	s.mu.Unlock()
	if len(due) == 0 {
		return
	}
	l, err := s.directory("running")
	if err != nil {
		return
	}
	for name, role := range due {
		why := ""
		if l == nil {
			why = "no directory is asked any more"
		} else {
			res, refused, err := s.askDirectory(l, name, "", false)
			var un *ldapauth.Unreachable
			switch {
			case errors.As(err, &un):
				continue
			case err != nil:
				why = "the directory no longer knows the admin (" + refused + ")"
			default:
				if now := roleOf(l, res.Groups); now == "" {
					why = "in no group that gives a role any more"
				} else if now != role {
					why = "the directory now gives the role " + now
				}
			}
		}
		if why != "" {
			audit(name, "the directory", "logged out, %s", why)
			s.endSessions(name)
			continue
		}
		s.mu.Lock()
		for _, sess := range s.sessions {
			if sess.name == name {
				sess.checked = now
			}
		}
		s.mu.Unlock()
	}
}

// RecheckLoop keeps Recheck going until the process ends.
func (s *Server) RecheckLoop() {
	for {
		time.Sleep(time.Minute)
		s.Recheck()
	}
}

// ---- the settings ----

// LDAP is the settings as the page has them. The password is never sent
// out: a placeholder stands for one that is set.
type LDAP struct {
	Enabled        bool       `json:"enabled"`
	Servers        []string   `json:"servers"`
	Security       string     `json:"security"` // ldaps | starttls
	TrustedCA      string     `json:"trusted_ca"`
	BindDN         string     `json:"bind_dn"`
	BindPassword   string     `json:"bind_password"`
	BaseDN         string     `json:"base_dn"`
	LoginAttribute string     `json:"login_attribute"`
	SecondFactor   bool       `json:"second_factor"`
	NestedGroups   bool       `json:"nested_groups"`
	Roles          []LDAPRole `json:"roles"`
}

// LDAPRole gives the members of a group a role.
type LDAPRole struct {
	Group string `json:"group"`
	Role  string `json:"role"`
}

func (s *Server) ldapGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	c, pending, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	out := LDAP{Servers: []string{}, Security: config.LDAPS, LoginAttribute: "uid", SecondFactor: true, Roles: []LDAPRole{}}
	if c.AdminAuth != nil && c.AdminAuth.LDAP != nil {
		l := c.AdminAuth.LDAP
		out.Enabled, out.Servers, out.Security, out.TrustedCA = l.Enabled, list(l.Servers), l.SecurityOf(), l.TrustedCA
		out.BindDN, out.BaseDN, out.LoginAttribute, out.SecondFactor, out.NestedGroups = l.BindDN, l.BaseDN, l.LoginAttributeOf(), !l.NoSecondFactor, l.NestedGroups
		if l.BindPassword != "" {
			out.BindPassword = config.Redacted
		}
		for _, r := range l.Roles {
			out.Roles = append(out.Roles, LDAPRole{Group: r.Group, Role: r.Role})
		}
	}
	// The trusted CAs to choose from.
	cas := []string{}
	if resp, err := s.Backend(control.Request{Op: control.OpPKI, Sub: control.PKIList}); err == nil && resp != nil {
		for _, it := range resp.PKI {
			if it.Kind == control.PKIKindTrusted {
				cas = append(cas, it.Name)
			}
		}
	}
	reply(w, http.StatusOK, map[string]any{"ldap": out, "pending": pending, "trusted_cas": cas, "roles": accounts.Roles})
}

// ldapPut sets the settings in the candidate. Only a superuser decides who
// may log in.
func (s *Server) ldapPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	var in LDAP
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.LDAP{Enabled: in.Enabled, Servers: in.Servers, Security: in.Security, TrustedCA: in.TrustedCA, BindDN: strings.TrimSpace(in.BindDN),
		BindPassword: in.BindPassword, BaseDN: strings.TrimSpace(in.BaseDN), LoginAttribute: strings.TrimSpace(in.LoginAttribute), NoSecondFactor: !in.SecondFactor, NestedGroups: in.NestedGroups}
	// The defaults are not written out.
	if n.Security == config.LDAPS {
		n.Security = ""
	}
	if n.LoginAttribute == "uid" {
		n.LoginAttribute = ""
	}
	for _, role := range in.Roles {
		n.Roles = append(n.Roles, config.LDAPRole{Group: strings.TrimSpace(role.Group), Role: role.Role})
	}
	// A password left as the placeholder keeps its present value, for the
	// servers it was entered for (D293).
	if n.BindPassword == config.Redacted {
		n.BindPassword = ""
		if c.AdminAuth != nil && c.AdminAuth.LDAP != nil && c.AdminAuth.LDAP.SameDestination(&n) {
			n.BindPassword = c.AdminAuth.LDAP.BindPassword
		} else if n.BindDN != "" {
			fail(w, http.StatusUnprocessableEntity, "password_needed", "enter the password of the account to search with again: the servers, the account or the way they are met changed")
			return
		}
	}
	if n.BindDN == "" {
		n.BindPassword = ""
	}
	if c.AdminAuth == nil {
		c.AdminAuth = &config.AdminAuth{}
	}
	c.AdminAuth.LDAP = &n
	// Nothing set at all is nothing in the file.
	if !n.Enabled && len(n.Servers) == 0 && n.TrustedCA == "" && n.BindDN == "" && n.BaseDN == "" && len(n.Roles) == 0 && n.LoginAttribute == "" && n.Security == "" && !n.NoSecondFactor && !n.NestedGroups {
		c.AdminAuth.LDAP = nil
	}
	s.storeAuth(w, c)
}

// ldapTest asks the directory of the candidate about one name, without a
// password: whether the servers answer, the entry found, its groups and
// the role they give. With a password it also proves it. Nothing is
// changed, and nobody is logged in.
func (s *Server) ldapTest(w http.ResponseWriter, r *http.Request, sess *session) {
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
	l, err := s.directory("candidate")
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", err.Error())
		return
	case l == nil || len(l.Servers) == 0 || l.BaseDN == "":
		reply(w, http.StatusOK, map[string]any{"ok": false, "message": "Save a server and a base first."})
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if name == "" {
		reply(w, http.StatusOK, map[string]any{"ok": false, "message": "Give a name to look up."})
		return
	}
	res, why, err := s.askDirectory(l, name, req.Password, req.Password != "")
	out := map[string]any{"ok": err == nil, "server": res.Server, "dn": res.DN, "groups": list(res.Groups), "proved": err == nil && req.Password != ""}
	var un *ldapauth.Unreachable
	switch {
	case errors.As(err, &un):
		out["message"] = "The directory could not be asked: " + un.Detail
	case err != nil:
		out["message"] = "Not accepted: " + why
	default:
		role := roleOf(l, res.Groups)
		out["role"] = role
		if role == "" {
			out["message"] = "Found, but in no group that gives a role: this admin could not log in."
		}
		if a, gerr := s.Accounts.Get(name); gerr == nil && a.Source == "" {
			out["message"] = "The gateway has an account of its own named " + name + ": that one is used at login, and the directory is not asked."
		}
	}
	reply(w, http.StatusOK, out)
}
