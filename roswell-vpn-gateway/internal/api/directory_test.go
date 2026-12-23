// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/ldapauth"
	"roswell-vpn-gateway/internal/radiusauth"
	"roswell-vpn-gateway/internal/tacacsauth"
	"roswell-vpn-gateway/internal/totp"
)

// dir is a directory with two admins, and what was asked of it.
type dir struct {
	down  bool
	asked []string
}

const dirPW = "the directory's password"

func (d *dir) check(_ ldapauth.Settings, name, password string, prove bool) (ldapauth.Result, string, error) {
	d.asked = append(d.asked, name)
	if d.down {
		return ldapauth.Result{}, "", &ldapauth.Unreachable{Detail: "no server answers"}
	}
	groups := map[string][]string{
		"dora":  {"cn=vpn-admins,ou=groups,dc=lab,dc=test", "cn=staff,ou=groups,dc=lab,dc=test"},
		"oscar": {"CN=VPN-Operators, OU=Groups, DC=lab, DC=test"},
		"nina":  {"cn=staff,ou=groups,dc=lab,dc=test"},
	}[name]
	if groups == nil {
		return ldapauth.Result{}, "no entry", ldapauth.ErrCredentials
	}
	res := ldapauth.Result{DN: "uid=" + name + ",ou=people,dc=lab,dc=test", Groups: groups, Server: "ldap.lab.test:636"}
	if prove && password != dirPW {
		return res, "wrong password", ldapauth.ErrCredentials
	}
	return res, "", nil
}

func withDirectory(t *testing.T, secondFactor bool) (*env, *dir) {
	e := setup(t)
	d := &dir{}
	e.s.Directory = d.check
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op != control.OpAdminAuth {
			return &control.Response{OK: true, Text: "answer to " + r.Op}, nil
		}
		b, _ := json.Marshal(control.AdminAuth{LDAP: &control.LDAPAuth{Enabled: true, Servers: []string{"ldap.lab.test"}, BaseDN: "dc=lab,dc=test", LoginAttribute: "uid",
			NoSecondFactor: !secondFactor, Roles: []control.LDAPRole{
				{Group: "cn=vpn-admins,ou=groups,dc=lab,dc=test", Role: accounts.RoleSuperuser},
				{Group: "cn=staff,ou=groups,dc=lab,dc=test", Role: accounts.RoleReadOnly},
				{Group: "cn=vpn-operators,ou=groups,dc=lab,dc=test", Role: accounts.RoleOperator}}}})
		return &control.Response{OK: true, Text: string(b)}, nil
	}
	return e, d
}

func login(e *env, name, password string) (int, map[string]any) {
	return e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": name, "password": password})
}

func TestAnAdminOfTheDirectoryLogsIn(t *testing.T) {
	e, d := withDirectory(t, true)
	e.create("alice", accounts.RoleSuperuser)

	// The highest role of the admin's groups; the gateway's own second
	// factor is set up at the first login.
	code, out := login(e, "Dora", dirPW)
	if code != 200 || out["next"] != "enrol" || out["secret"] == "" {
		t.Fatalf("%d %v", code, out)
	}
	a, err := e.s.Accounts.Get("dora")
	if err != nil || a.Role != accounts.RoleSuperuser || a.Source != accounts.SourceLDAP {
		t.Fatalf("%+v %v", a, err)
	}
	// Until the code is given the session can do nothing.
	if code, _ := e.call(webUID, "GET", "/api/v1/session", out["token"].(string), nil); code == 200 {
		t.Fatal("a session without its second factor was let in")
	}
	// A group's name is compared without regard to case and spaces.
	if code, out := login(e, "oscar", dirPW); code != 200 || out["next"] != "enrol" {
		t.Fatalf("%d %v", code, out)
	}
	if a, _ := e.s.Accounts.Get("oscar"); a.Role != accounts.RoleOperator {
		t.Fatalf("oscar is %s", a.Role)
	}
	// Refused alike: a wrong password, a name the directory does not know.
	for _, c := range [][2]string{{"dora", "wrong"}, {"nobody", dirPW}, {"dora", ""}} {
		if code, out := login(e, c[0], c[1]); code != http.StatusUnauthorized || out["error"] != "login_failed" {
			t.Fatalf("%v: %d %v", c, code, out)
		}
	}
	// The directory's password is no password here.
	if _, err := e.s.Accounts.CheckPasswordOf("dora", dirPW, here); err == nil {
		t.Fatal("the account of a directory admin has a password")
	}

	// An account of the gateway's own is never asked of the directory.
	d.asked = nil
	if code, out := login(e, "alice", pw); code != 200 || out["next"] != "enrol" {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ := login(e, "alice", dirPW); code != http.StatusUnauthorized {
		t.Fatal("a local account was let in with a password of the directory")
	}
	// (For the refused one it was asked about nobody, D361.)
	if strings.Contains(strings.Join(d.asked, " "), "alice") {
		t.Fatalf("the directory was asked about a local account: %v", d.asked)
	}
}

func TestADirectoryThatDoesNotAnswer(t *testing.T) {
	e, d := withDirectory(t, true)
	e.create("alice", accounts.RoleSuperuser)
	d.down = true
	code, out := login(e, "dora", dirPW)
	if code != http.StatusUnauthorized || !strings.Contains(fmt.Sprint(out["message"]), "cannot reach the directory now") {
		t.Fatalf("%d %v", code, out)
	}
	// The gateway's own accounts work all the same.
	if code, out := login(e, "alice", pw); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	// A directory that is down does not lock anybody out.
	d.down = false
	if code, _ := login(e, "dora", dirPW); code != 200 {
		t.Fatalf("after the directory came back: %d", code)
	}
}

func TestDirectoryLoginsWithoutTheSecondFactor(t *testing.T) {
	e, _ := withDirectory(t, false)
	code, out := login(e, "dora", dirPW)
	if code != 200 || out["next"] != nil || out["role"] != accounts.RoleSuperuser {
		t.Fatalf("%d %v", code, out)
	}
	if code, who := e.call(webUID, "GET", "/api/v1/session", out["token"].(string), nil); code != 200 || who["name"] != "dora" {
		t.Fatalf("%d %v", code, who)
	}
}

func TestGuessingADirectoryPasswordLocks(t *testing.T) {
	e, _ := withDirectory(t, true)
	if code, _ := login(e, "dora", dirPW); code != 200 {
		t.Fatal("first login")
	}
	// A name with an account, and one without: both are counted.
	for _, name := range []string{"dora", "ghost"} {
		for i := 0; i < accounts.MaxFailures; i++ {
			if code, _ := login(e, name, "guess"); code != http.StatusUnauthorized {
				t.Fatalf("%s guess %d: %d", name, i, code)
			}
		}
		if code, out := login(e, name, dirPW); code != http.StatusUnauthorized || !strings.Contains(fmt.Sprint(out), "refuses logins to this account from your address for some time") {
			t.Fatalf("%s after %d guesses: %d %v", name, accounts.MaxFailures, code, out)
		}
	}
	e.now = e.now.Add(accounts.LockoutPeriod + 1)
	if code, _ := login(e, "dora", dirPW); code != 200 {
		t.Fatal("still locked after the lockout period")
	}
}

// The directory's password is the first factor only: logging in again does
// not give new guesses at the gateway's code (D293).
func TestADirectoryPasswordDoesNotResetCodeGuesses(t *testing.T) {
	e, _ := withDirectory(t, true)
	code, out := login(e, "dora", dirPW)
	if code != 200 || out["next"] != "enrol" {
		t.Fatalf("%d %v", code, out)
	}
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
	if code, _ := e.call(webUID, "POST", "/api/v1/login/enrol", out["token"].(string), map[string]string{"code": totp.Code(secret, totp.Step(e.now))}); code != 200 {
		t.Fatal("enrolment")
	}
	e.now = e.now.Add(2 * totp.Period)
	for i := 0; i < accounts.MaxFailures; i++ {
		code, out := login(e, "dora", dirPW)
		if code != 200 || out["next"] != "code" {
			t.Fatalf("login %d: %d %v", i, code, out)
		}
		if code, _ := e.call(webUID, "POST", "/api/v1/login/code", out["token"].(string), map[string]string{"code": "000000"}); code != http.StatusUnauthorized {
			t.Fatalf("wrong code %d: %d", i, code)
		}
	}
	// Locked now, with the right code too.
	code, out = login(e, "dora", dirPW)
	if code == 200 {
		if code, _ := e.call(webUID, "POST", "/api/v1/login/code", out["token"].(string), map[string]string{"code": totp.Code(secret, totp.Step(e.now))}); code == 200 {
			t.Fatal("five wrong codes over five logins did not lock the account")
		}
	}
}

func TestADirectoryAdminWithoutARoleAndAChangedRole(t *testing.T) {
	e, _ := withDirectory(t, false)
	// In a group, but none that gives... nina's only group gives read-only.
	code, out := login(e, "nina", dirPW)
	if code != 200 || out["role"] != accounts.RoleReadOnly {
		t.Fatalf("%d %v", code, out)
	}
	tok := out["token"].(string)
	// The directory's role cannot be changed here, nor a password set.
	if err := e.s.Accounts.SetRole("nina", accounts.RoleSuperuser); err == nil {
		t.Fatal("the role of a directory admin was changed here")
	}
	if err := e.s.Accounts.SetPassword("nina", pw); err == nil {
		t.Fatal("a directory admin was given a password here")
	}
	// The mapping changes: the next login has the new role, and the
	// sessions with the old one end.
	old := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		resp, err := old(r)
		if r.Op == control.OpAdminAuth {
			var a control.AdminAuth
			_ = json.Unmarshal([]byte(resp.Text), &a)
			a.LDAP.Roles = []control.LDAPRole{{Group: "cn=staff,ou=groups,dc=lab,dc=test", Role: accounts.RoleAdmin}}
			b, _ := json.Marshal(a)
			resp.Text = string(b)
		}
		return resp, err
	}
	if code, out := login(e, "nina", dirPW); code != 200 || out["role"] != accounts.RoleAdmin {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil); code == 200 {
		t.Fatal("a session with the role of before went on")
	}
	// No group that gives a role: no access.
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		resp, err := old(r)
		if r.Op == control.OpAdminAuth {
			var a control.AdminAuth
			_ = json.Unmarshal([]byte(resp.Text), &a)
			a.LDAP.Roles = a.LDAP.Roles[:1]
			b, _ := json.Marshal(a)
			resp.Text = string(b)
		}
		return resp, err
	}
	if code, _ := login(e, "nina", dirPW); code != http.StatusUnauthorized {
		t.Fatalf("an admin in no group that gives a role got %d", code)
	}
}

// The roles a group can give are the roles there are.
func TestTheRolesOfTheConfigurationAreTheAccountStores(t *testing.T) {
	if !reflect.DeepEqual(config.AdminRoles, accounts.Roles) {
		t.Fatalf("%v and %v", config.AdminRoles, accounts.Roles)
	}
}

// An admin who leaves the directory, or the groups that give a role, is
// logged out within minutes (D280); a directory that is down ends nobody's
// session.
func TestADirectoryAdminWhoLeavesIsLoggedOut(t *testing.T) {
	e, d := withDirectory(t, false)
	_, out := login(e, "dora", dirPW)
	tok := out["token"].(string)
	in := func() bool { code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil); return code == 200 }
	e.s.Recheck()
	if len(d.asked) != 1 || !in() {
		t.Fatalf("asked again at once, or logged out: %v", d.asked)
	}
	e.now = e.now.Add(RecheckEvery)
	d.down = true
	e.s.Recheck()
	if !in() {
		t.Fatal("a directory that is down ended a session")
	}
	d.down = false
	e.s.Recheck()
	if len(d.asked) != 3 || !in() {
		t.Fatalf("%v", d.asked)
	}
	// Gone from the directory.
	e.now = e.now.Add(RecheckEvery)
	old := e.s.Directory
	e.s.Directory = func(s ldapauth.Settings, name, password string, prove bool) (ldapauth.Result, string, error) {
		return ldapauth.Result{}, "no entry", ldapauth.ErrCredentials
	}
	e.s.Recheck()
	if in() {
		t.Fatal("an admin who left the directory stayed logged in")
	}
	e.s.Directory = old
	// A principal name is a name here; other characters are not.
	if code, _ := login(e, "Dora@Lab.Test", dirPW); code != http.StatusUnauthorized || d.asked[len(d.asked)-1] != "dora@lab.test" {
		t.Fatalf("%d %v", code, d.asked)
	}
	n := len(d.asked)
	if code, _ := login(e, "dora)(uid=*", dirPW); code != http.StatusUnauthorized || strings.Contains(strings.Join(d.asked[n:], " "), "dora") {
		t.Fatal("a name that is none was asked of the directory")
	}
}

// RADIUS is asked after the directory, and only when the directory did not
// let the admin in (D281).
func TestRADIUSAfterTheDirectory(t *testing.T) {
	e, d := withDirectory(t, false)
	e.create("alice", accounts.RoleSuperuser)
	var asked []string
	down := false
	e.s.RADIUS = func(_ radiusauth.Settings, name, password string) (radiusauth.Result, string, error) {
		asked = append(asked, name)
		switch {
		case down:
			return radiusauth.Result{}, "", &radiusauth.Unreachable{Detail: "no answer"}
		case name == "rita" && password == dirPW:
			return radiusauth.Result{Server: "10.1.1.1:1812", FilterID: []string{"noc", "vpn-admins"}, Class: []string{"x"}}, "", nil
		case name == "carl" && password == dirPW:
			return radiusauth.Result{Server: "10.1.1.1:1812", Class: []string{"vpn-admins"}}, "", nil
		}
		return radiusauth.Result{}, "rejected", radiusauth.ErrCredentials
	}
	old := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		resp, err := old(r)
		if r.Op == control.OpAdminAuth {
			var a control.AdminAuth
			_ = json.Unmarshal([]byte(resp.Text), &a)
			a.RADIUS = &control.RADIUSAuth{Enabled: true, Servers: []string{"10.1.1.1:1812"}, Secret: "shared", RoleAttribute: "filter-id",
				Roles: []control.RADIUSRole{{Value: "vpn-admins", Role: accounts.RoleAdmin}, {Value: "noc", Role: accounts.RoleOperator}}}
			b, _ := json.Marshal(a)
			resp.Text = string(b)
		}
		return resp, err
	}
	// The directory knows dora: RADIUS is not asked.
	if code, out := login(e, "dora", dirPW); code != 200 || out["role"] != accounts.RoleSuperuser || len(asked) != 0 {
		t.Fatalf("%d %v %v", code, out, asked)
	}
	// It does not know rita: RADIUS does, and her values give admin. The
	// gateway's own second factor follows, as RADIUS has it enabled here.
	code, out := login(e, "rita", dirPW)
	if code != 200 || out["next"] != "enrol" {
		t.Fatalf("%d %v", code, out)
	}
	if a, _ := e.s.Accounts.Get("rita"); a.Role != accounts.RoleAdmin || a.Source != accounts.SourceRADIUS {
		t.Fatalf("%+v", a)
	}
	// Accepted, but the role is in another attribute than the one read.
	if code, _ := login(e, "carl", dirPW); code != http.StatusUnauthorized {
		t.Fatalf("an admin without a role value got %d", code)
	}
	// Nobody knows the name: refused, not "does not answer".
	if code, _ := login(e, "ghost", dirPW); code != http.StatusUnauthorized {
		t.Fatalf("%d", code)
	}
	// Both down: said as that. One down, the other refusing: refused.
	d.down, down = true, true
	if code, out := login(e, "rita", dirPW); code != http.StatusUnauthorized || !strings.Contains(fmt.Sprint(out["message"]), "cannot reach the directory and RADIUS now") {
		t.Fatalf("%d %v", code, out)
	}
	d.down = false
	if code, _ := login(e, "rita", dirPW); code != http.StatusUnauthorized {
		t.Fatalf("%d", code)
	}
	// A local account is asked of nobody.
	n := len(asked)
	if code, _ := login(e, "alice", pw); code != 200 || len(asked) != n {
		t.Fatalf("RADIUS was asked about a local account")
	}
}

// TACACS+ is asked after the directory and RADIUS, and only when neither
// let the admin in (D299). Its authorization reply gives the role.
func TestTACACSAfterTheOthers(t *testing.T) {
	e, d := withDirectory(t, false)
	e.create("alice", accounts.RoleSuperuser)
	var asked []string
	var from string
	down := false
	e.s.RADIUS = func(radiusauth.Settings, string, string) (radiusauth.Result, string, error) {
		return radiusauth.Result{}, "rejected", radiusauth.ErrCredentials
	}
	e.s.TACACS = func(s tacacsauth.Settings, name, password, remAddr string) (tacacsauth.Result, string, error) {
		asked, from = append(asked, name), remAddr
		if s.Service != "shell" || s.Port != "web" {
			t.Errorf("asked with %+v", s)
		}
		switch {
		case down:
			return tacacsauth.Result{}, "", &tacacsauth.Unreachable{Detail: "no answer"}
		case name == "tina" && password == dirPW:
			return tacacsauth.Result{Server: "10.1.1.2:49", Authorized: true, Attributes: []string{"priv-lvl=15", "roswell-group=vpn-admins"}}, "", nil
		case name == "tom" && password == dirPW:
			return tacacsauth.Result{Server: "10.1.1.2:49", Authorized: true, Attributes: []string{"priv-lvl=3"}}, "", nil
		case name == "ted" && password == dirPW:
			return tacacsauth.Result{Server: "10.1.1.2:49"}, "the server does not allow the service shell", nil
		}
		return tacacsauth.Result{}, "rejected", tacacsauth.ErrCredentials
	}
	old := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		resp, err := old(r)
		if r.Op == control.OpAdminAuth {
			var a control.AdminAuth
			_ = json.Unmarshal([]byte(resp.Text), &a)
			a.RADIUS = &control.RADIUSAuth{Enabled: true, Servers: []string{"10.1.1.1:1812"}, Secret: "shared", RoleAttribute: "filter-id",
				Roles: []control.RADIUSRole{{Value: "vpn-admins", Role: accounts.RoleAdmin}}}
			a.TACACS = &control.TACACSAuth{Enabled: true, Servers: []string{"10.1.1.2:49"}, Secret: "shared", Service: "shell", RoleAttribute: "priv-lvl",
				Roles: []control.RADIUSRole{{Value: "15", Role: accounts.RoleSuperuser}, {Value: "7", Role: accounts.RoleOperator}}}
			b, _ := json.Marshal(a)
			resp.Text = string(b)
		}
		return resp, err
	}
	// The directory knows dora: TACACS+ is not asked.
	if code, out := login(e, "dora", dirPW); code != 200 || out["role"] != accounts.RoleSuperuser || len(asked) != 0 {
		t.Fatalf("%d %v %v", code, out, asked)
	}
	// Neither knows tina: TACACS+ does, and priv-lvl 15 gives superuser,
	// with the gateway's second factor after it.
	code, out := login(e, "tina", dirPW)
	if code != 200 || out["next"] != "enrol" {
		t.Fatalf("%d %v", code, out)
	}
	if a, _ := e.s.Accounts.Get("tina"); a.Role != accounts.RoleSuperuser || a.Source != accounts.SourceTACACS {
		t.Fatalf("%+v", a)
	}
	if from == "" {
		t.Error("the server is not told where the admin logs in from")
	}
	// A value that gives no role, and a service that is not allowed.
	for _, name := range []string{"tom", "ted"} {
		if code, _ := login(e, name, dirPW); code != http.StatusUnauthorized {
			t.Fatalf("%s got %d", name, code)
		}
	}
	// The server does not answer, and the others refuse: refused.
	down = true
	if code, _ := login(e, "tina", dirPW); code != http.StatusUnauthorized {
		t.Fatalf("%d", code)
	}
	// All of them down: said as that.
	d.down = true
	e.s.RADIUS = func(radiusauth.Settings, string, string) (radiusauth.Result, string, error) {
		return radiusauth.Result{}, "", &radiusauth.Unreachable{Detail: "no answer"}
	}
	if code, out := login(e, "tina", dirPW); code != http.StatusUnauthorized || !strings.Contains(fmt.Sprint(out["message"]), "cannot reach the directory and RADIUS and TACACS+ now") {
		t.Fatalf("%d %v", code, out)
	}
}
