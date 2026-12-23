// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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

// Names nobody has an account for are counted in s.limits() as those that
// have one are in the store, so that the gateway is no way around that to
// guess a directory's passwords. A full table forgets the names that are
// not refused first (M4, D296): filling it with new names frees none.
//
// guessTry counts an attempt as a failure before the password is asked about
// (D363), as Store.ExternalTry does; undo takes it back, an error says that
// the attempt is not to be checked.
func (s *Server) guessTry(name, key string) (undo func(), err error) {
	now, l := s.now(), s.limits()
	l.guessMu.Lock()
	defer l.guessMu.Unlock()
	if l.held.Held(name, now) {
		return nil, accounts.ErrHeld
	}
	one, ok := l.guesses.Try(name+"\x00", key, false, now)
	if !ok {
		return nil, accounts.ErrLocked
	}
	all, _ := l.held.Try(name, now)
	return func() {
		l.guessMu.Lock()
		defer l.guessMu.Unlock()
		one()
		all()
	}, nil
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
	who                 string            // for the log: the entry, the server
	id                  accounts.Identity // who the directory says it is (D361)
	noSecondFactor      bool
	// gives is the role the settings give, as they are when it is called,
	// for what the server said; on, whether the source is asked at all (D363).
	gives func(control.AdminAuth) (role string, on bool)
}

// nobody is a name that no server outside the gateway knows, with a
// password nobody has: asked instead of what was typed when that is not to
// leave the gateway, or cannot (D361).
const nobody = "roswell-no-such-admin"

func noPassword() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// askOutside asks the sources about a login, in order, until one lets the
// admin in, and remembers which of them could not be asked.
func (s *Server) askOutside(a control.AdminAuth, name, password, from string) []external {
	var said []external
	if l := a.LDAP; l != nil {
		e := external{source: accounts.SourceLDAP, noSecondFactor: l.NoSecondFactor}
		res, why, err := s.askDirectory(l, name, password, true)
		e.id = identityOf(res)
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
		n, p := name, password
		if len(p) > radiusauth.MaxPassword {
			n, p = nobody, noPassword() // refused, as any wrong password is
		}
		res, why, err := s.askRADIUS(r, n, p)
		var un *radiusauth.Unreachable
		switch {
		case errors.As(err, &un):
			e.down = un.Detail
		case err != nil:
			e.refused = why
		default:
			e.who = res.Server
			e.gives = func(a control.AdminAuth) (string, bool) {
				if a.RADIUS == nil {
					return "", false
				}
				return radiusRole(a.RADIUS, res), true
			}
			if e.role = radiusRole(r, res); e.role == "" {
				e.refused = "accepted by " + res.Server + ", with no value of the role attribute that gives a role"
			}
		}
		said = append(said, e)
	}
	if t := a.TACACS; t != nil && !accepted(said) {
		e := external{source: accounts.SourceTACACS, noSecondFactor: t.NoSecondFactor}
		n, p := name, password
		if len(p) > tacacsauth.MaxPassword {
			n, p = nobody, noPassword()
		}
		res, why, err := s.askTACACS(t, n, p, from)
		var un *tacacsauth.Unreachable
		switch {
		case errors.As(err, &un):
			e.down = un.Detail
		case err != nil:
			e.refused = why
		default:
			e.who = res.Server
			e.gives = func(a control.AdminAuth) (string, bool) {
				if a.TACACS == nil {
					return "", false
				}
				return tacacsRole(a.TACACS, res), true
			}
			if e.role = tacacsRole(t, res); e.role == "" {
				e.refused = "accepted by " + res.Server + ", with no value of " + t.RoleAttribute + " that gives a role"
				if !res.Authorized {
					e.refused = "accepted by " + res.Server + ": " + why
				}
			}
		}
		said = append(said, e)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down == nil {
		s.down = map[string]bool{}
	}
	for _, e := range said {
		s.down[e.source] = e.down != ""
	}
	return said
}

// downNow names the sources that could not be asked when they last were,
// and are in use.
func (s *Server) downNow(a control.AdminAuth) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, x := range []struct {
		source string
		on     bool
	}{{accounts.SourceLDAP, a.LDAP != nil}, {accounts.SourceRADIUS, a.RADIUS != nil}, {accounts.SourceTACACS, a.TACACS != nil}} {
		if x.on && s.down[x.source] {
			out = append(out, sourceName(x.source))
		}
	}
	return strings.Join(out, " and ")
}

// loginExternal is the first step of a login for a name the gateway has no
// account of its own for. The sources are asked in a fixed order, the
// directory, then RADIUS, then TACACS+, and the first that accepts the name and the
// password and gives a role is the one. had is the account there is from an
// earlier login of that admin, if any. refuse answers a login that is
// refused, and is told whether the sources were asked.
func (s *Server) loginExternal(w http.ResponseWriter, a control.AdminAuth, name, password string, had *accounts.Account, from, key string, notFailed func(), refuse func(asked bool)) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !accounts.ExternalName(name) || password == "" {
		audit(name, from, "login refused: not a name an admin can have, or no password")
		refuse(false)
		return
	}
	// Counted before the servers are asked, which takes a moment: logins
	// sent at the same time are each counted before any is answered (D363).
	// Against the account there is for the admin, which a superuser can
	// delete to let the admin in again, or here.
	try, counted := s.guessTry, name
	if had != nil {
		try, counted = s.Accounts.ExternalTry, had.Name
	}
	undo, closed := try(counted, key)
	if closed != nil {
		audit(name, from, "login refused unchecked: %v", closed)
		refuse(false)
		return
	}
	said := s.askOutside(a, name, password, from)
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
		// Of two names of one entry both count against its one account.
		who := ""
		for _, e := range said {
			if who == "" {
				who = s.Accounts.KnownAs(e.id)
			}
		}
		if who != "" && who != counted {
			s.Accounts.ExternalFailed(who, key)
		}
		refuse(true)
		return
	default:
		// None of the servers answered: no guess at the name's password.
		// The answer is that of any other login that is refused (D361), and
		// says so whatever the name.
		undo()
		refuse(true)
		return
	}
	undo()
	// The account is the identity's, not the name's that was typed (D361).
	asked := name
	acct, was, err := s.externalAccount(asked, key, ok)
	if err != nil {
		audit(asked, from, "login refused: accepted by %s (%s), but %v", sourceName(ok.source), ok.who, err)
		refuse(true)
		return
	}
	notFailed()
	if err := s.Accounts.SetLoginName(acct.Name, asked, s.now()); err != nil {
		log.Printf("the name %s logged in with could not be recorded: %v", acct.Name, err)
	}
	if name, had = acct.Name, was; name != asked {
		audit(asked, from, "%s knows this admin as %s too: the account %s is used", sourceName(ok.source), name, name)
	}
	if had != nil && had.Role != ok.role {
		audit(name, from, "%s now gives the role %s (was %s)", sourceName(ok.source), ok.role, had.Role)
		s.endSessions(name)
	}
	now := s.now()
	sess := &session{name: acct.Name, asked: asked, role: acct.Role, created: now, seen: now, source: ok.source, checked: now, answered: now, gives: ok.gives, from: from, limitKey: key}
	out := loginReply{Name: acct.Name, Role: acct.Role}
	if ok.noSecondFactor {
		s.Accounts.LoginDone(name, key)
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

func identityOf(res ldapauth.Result) accounts.Identity {
	return accounts.Identity{ID: res.ID, DN: res.DN, Names: res.Names}
}

// externalAccount finds or makes the account of an admin whom a source
// outside the gateway has just accepted, and gives it the role; was is the
// account as it was before, nil for a new one. One login at a time: two
// names of one person, sent at once, do not make two accounts.
func (s *Server) externalAccount(name, key string, ok *external) (acct accounts.Account, was *accounts.Account, err error) {
	s.externalMu.Lock()
	defer s.externalMu.Unlock()
	known, err := s.Accounts.AccountFor(name, ok.id, !ok.noSecondFactor)
	if err != nil {
		return acct, nil, err
	}
	if a, err := s.Accounts.Get(known); err == nil {
		was = &a
		if err := s.Accounts.Refused(known, key); err != nil {
			return acct, was, err
		}
	}
	if acct, err = s.Accounts.External(known, ok.role, ok.source); err != nil {
		return acct, was, err
	}
	return acct, was, s.Accounts.Bind(known, ok.id)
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

// UnaskedFor is how long an admin of the directory stays logged in while the
// directory cannot be asked (D363): long enough to repair the gateway or the
// way to the directory, not to outstay being removed from it.
const UnaskedFor = 30 * time.Minute

// Recheck looks at who is logged in from a source outside the gateway (the
// gateway's own accounts are no part of this).
//
// It asks the directory about every admin of its that was not asked about
// for RecheckEvery: one that is gone from it, is disabled, locked or expired
// in it (D361), or is gone from every group that gives a role, or whose role
// changed, is logged out. A directory that cannot be asked ends nobody's
// session at once, as it may be the reason the admin is on the gateway, but
// does after UnaskedFor; the log says both.
//
// A RADIUS or TACACS+ server cannot be asked again without the password. The
// settings can (D363): a session ends when its source is not asked any more,
// or gives another role now for what the server said at the login.
func (s *Server) Recheck() {
	now := s.now()
	type who struct{ name, asked, source, role string }
	due := map[who][]session{}
	s.mu.Lock()
	for _, sess := range s.sessions {
		if sess.source != "" && (sess.source != accounts.SourceLDAP || now.Sub(sess.checked) >= RecheckEvery) {
			k := who{sess.name, sess.asked, sess.source, sess.role}
			due[k] = append(due[k], *sess)
		}
	}
	s.mu.Unlock()
	if len(due) == 0 {
		return
	}
	a, unread := s.adminAuth("running")
	for of, all := range due {
		// why logs the admin out; down says that nobody could be asked.
		why, down := "", ""
		switch {
		case unread != nil:
			down = "the settings could not be read: " + unread.Error()
		case of.source != accounts.SourceLDAP:
			for _, sess := range all {
				if why == "" {
					why = noRoleNow(sess.gives, a, sourceName(of.source), of.role)
				}
			}
		case a.LDAP == nil:
			why = "no directory is asked any more"
		default:
			why, down = s.recheckDirectory(a.LDAP, of.name, of.asked, of.role)
		}
		if down != "" {
			since, said := all[0].answered, false
			for _, sess := range all {
				if sess.answered.Before(since) {
					since = sess.answered
				}
				said = said || sess.unasked
			}
			if over := since.Add(UnaskedFor); !now.Before(over) {
				why = fmt.Sprintf("%s could not be asked for %d minutes", sourceName(of.source), int(now.Sub(since)/time.Minute))
			} else if !said {
				log.Printf("%s could not be asked whether %s is still an admin (%s): logged out at %s unless it answers before",
					sourceName(of.source), oneLine(of.name), oneLine(down), over.Format("15:04"))
			}
		}
		if why != "" {
			audit(of.name, sourceName(of.source), "logged out, %s", why)
		}
		s.mu.Lock()
		for k, sess := range s.sessions {
			switch {
			case sess.name != of.name || sess.asked != of.asked || sess.source != of.source:
			case why != "":
				delete(s.sessions, k)
				s.ended(sess)
			case down != "":
				sess.unasked = true // and asked about again at the next look
			default:
				sess.checked, sess.answered, sess.unasked = now, now, false
			}
		}
		s.mu.Unlock()
	}
}

// noRoleNow says why the settings no longer give a role they gave at a
// login for what a RADIUS or TACACS+ server said then; "" when they do.
func noRoleNow(gives func(control.AdminAuth) (string, bool), a control.AdminAuth, source, role string) string {
	if gives == nil {
		return ""
	}
	switch now, on := gives(a); {
	case !on:
		return source + " is not asked about admins any more"
	case now == "":
		return "what " + source + " said at the login gives no role any more"
	case now != role:
		return "what " + source + " said at the login gives the role " + now + " now"
	}
	return ""
}

// recheckDirectory asks the directory about one admin that is logged in:
// why the session ends, or why the directory could not be asked.
func (s *Server) recheckDirectory(l *control.LDAPAuth, name, asked, role string) (why, down string) {
	res, refused, err := s.askDirectory(l, asked, "", false)
	var un *ldapauth.Unreachable
	switch {
	case errors.As(err, &un):
		return "", un.Detail
	case err != nil:
		return "the directory does not accept the admin any more (" + refused + ")", ""
	}
	switch now := roleOf(l, res.Groups); {
	case now == "":
		return "in no group that gives a role any more", ""
	case now != role:
		return "the directory now gives the role " + now, ""
	case !s.Accounts.Is(name, identityOf(res)):
		return "the name is another entry's in the directory now", ""
	}
	return "", ""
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
	c.Typed = typed(n.BindPassword)
	// A password left as the placeholder keeps its present value, for the
	// servers it was entered for (D293).
	if n.BindPassword == config.Redacted {
		n.BindPassword = ""
		if c.AdminAuth != nil && c.AdminAuth.LDAP != nil && c.AdminAuth.LDAP.SameDestination(&n) {
			n.BindPassword = c.AdminAuth.LDAP.BindPassword
		} else if n.BindDN != "" {
			fail(w, http.StatusUnprocessableEntity, "password_needed", "type the password of the search account again, because the servers, the account or the connection method changed")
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
	s.storeAuth(w, r, sess, c)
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
		reply(w, http.StatusOK, map[string]any{"ok": false, "message": "First, save a server and a base."})
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if name == "" {
		reply(w, http.StatusOK, map[string]any{"ok": false, "message": "Give a name for the search."})
		return
	}
	res, why, err := s.askDirectory(l, name, req.Password, req.Password != "")
	out := map[string]any{"ok": err == nil, "server": res.Server, "dn": res.DN, "groups": list(res.Groups), "proved": err == nil && req.Password != ""}
	var un *ldapauth.Unreachable
	switch {
	case errors.As(err, &un):
		out["message"] = "The gateway could not ask the directory: " + un.Detail
	case err != nil:
		out["message"] = "The directory did not accept the login: " + why
	default:
		role := roleOf(l, res.Groups)
		out["role"] = role
		if role == "" {
			out["message"] = "The directory found the admin, but in no group that gives a role. This admin cannot log in."
		}
		if a, gerr := s.Accounts.Get(name); gerr == nil && a.Source == "" {
			out["message"] = "The gateway has its own account with the name " + name + ". The gateway uses that account at login and does not ask the directory."
		}
	}
	reply(w, http.StatusOK, out)
}
