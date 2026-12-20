// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/base32"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/ldapauth"
	"roswell-vpn-gateway/internal/radiusauth"
	"roswell-vpn-gateway/internal/totp"
)

// person is an entry of the test's directory, found by any of its names.
type person struct {
	id, dn string
	names  []string
}

// withPeople is a gateway whose directory has these people, all of them
// superusers with the password dirPW, and whose RADIUS server accepts any
// name with it.
func withPeople(t *testing.T, people *[]person, ldap, radius bool) *env {
	e := setup(t)
	e.s.Directory = func(_ ldapauth.Settings, name, password string, prove bool) (ldapauth.Result, string, error) {
		for _, p := range *people {
			for _, n := range p.names {
				if n != name {
					continue
				}
				res := ldapauth.Result{DN: p.dn, ID: p.id, Names: p.names, Groups: []string{"cn=vpn"}}
				if prove && password != dirPW {
					return res, "wrong password", ldapauth.ErrCredentials
				}
				return res, "", nil
			}
		}
		return ldapauth.Result{}, "no entry", ldapauth.ErrCredentials
	}
	e.s.RADIUS = func(_ radiusauth.Settings, name, password string) (radiusauth.Result, string, error) {
		if password != dirPW {
			return radiusauth.Result{}, "rejected", radiusauth.ErrCredentials
		}
		return radiusauth.Result{FilterID: []string{"vpn"}}, "", nil
	}
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		var a control.AdminAuth
		if ldap {
			a.LDAP = &control.LDAPAuth{Enabled: true, LoginAttribute: "uid", Roles: []control.LDAPRole{{Group: "cn=vpn", Role: accounts.RoleSuperuser}}}
		}
		if radius {
			a.RADIUS = &control.RADIUSAuth{Enabled: true, RoleAttribute: "filter-id", Roles: []control.RADIUSRole{{Value: "vpn", Role: accounts.RoleSuperuser}}}
		}
		b, _ := json.Marshal(a)
		return &control.Response{OK: true, Text: string(b)}, nil
	}
	return e
}

// enrol logs an admin of the directory in for the first time, with a
// second factor, which is returned.
func (e *env) enrol(name string) []byte {
	e.t.Helper()
	code, out := login(e, name, dirPW)
	if code != 200 || out["next"] != "enrol" {
		e.t.Fatalf("first login of %s: %d %v", name, code, out)
	}
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
	if code, out := e.call(webUID, "POST", "/api/v1/login/enrol", out["token"].(string), map[string]string{"code": totp.Code(secret, totp.Step(e.now))}); code != 200 {
		e.t.Fatalf("enrolment of %s: %d %v", name, code, out)
	}
	e.now = e.now.Add(2 * totp.Period)
	return secret
}

func names(e *env) string {
	list, _ := e.s.Accounts.List()
	var out []string
	for _, a := range list {
		out = append(out, a.Name)
	}
	return strings.Join(out, " ")
}

// F30 (D361): another name of the same entry is the same admin, with the
// same account and the same second factor; it sets up none of its own.
func TestASecondNameOfAnEntryIsTheSameAdmin(t *testing.T) {
	for _, id := range []string{"entryUUID=1", ""} {
		people := []person{{id, "uid=dora,dc=lab", []string{"dora", "dora.m"}}, {"entryUUID=2", "uid=oscar,dc=lab", []string{"oscar"}}}
		e := withPeople(t, &people, true, false)
		secret := e.enrol("dora")
		code, out := login(e, "dora.m", dirPW)
		if code != 200 || out["next"] != "code" || out["secret"] != nil || out["name"] != "dora" {
			t.Fatalf("id %q: the second name: %d %v", id, code, out)
		}
		code, out = e.call(webUID, "POST", "/api/v1/login/code", out["token"].(string), map[string]string{"code": totp.Code(secret, totp.Step(e.now))})
		if code != 200 || out["name"] != "dora" {
			t.Fatalf("id %q: with the code: %d %v", id, code, out)
		}
		// Somebody else has an account of their own.
		e.enrol("oscar")
		if got := names(e); got != "dora oscar" {
			t.Errorf("id %q: accounts: %s", id, got)
		}
		// Wrong passwords under either name count against the one account.
		login(e, "dora", "guess")
		login(e, "dora.m", "guess")
		login(e, "dora", "guess")
		login(e, "dora.m", "guess")
		if err := e.s.Accounts.Refused("dora", here); err != nil {
			t.Errorf("id %q: after 4 failures: %v", id, err)
		}
		// The look at who is still an admin asks for the name that was
		// typed, which the entry may have alone by now.
		tok := out["token"].(string)
		if login(e, "dora.m", "guess"); e.s.Accounts.Refused("dora", here) == nil {
			t.Errorf("id %q: five failures under two names are not five", id)
		}
		people[0].names = []string{"dora.m"}
		e.now = e.now.Add(RecheckEvery)
		e.s.Recheck()
		if code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil); code != 200 {
			t.Errorf("id %q: logged out, though the entry is there by the name typed", id)
		}
	}
}

// An account of an earlier release is bound to nobody yet. It goes on
// working and is bound at the next login, and until then another name of
// the same entry finds it by the names the entry has.
func TestAnAccountOfAnEarlierReleaseIsBound(t *testing.T) {
	people := []person{{"entryUUID=1", "uid=dora,dc=lab", []string{"dora", "dora.m"}}}
	for _, first := range []string{"dora", "dora.m"} {
		e := withPeople(t, &people, true, false)
		// As 1.11 made it.
		if _, err := e.s.Accounts.External("dora", accounts.RoleSuperuser, accounts.SourceLDAP); err != nil {
			t.Fatal(err)
		}
		secret, _ := e.s.Accounts.StartEnrolment("dora")
		if err := e.s.Accounts.ConfirmEnrolment("dora", totp.Code(secret, totp.Step(e.now)), here, secret); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{first, "dora.m", "dora"} {
			if code, out := login(e, name, dirPW); code != 200 || out["next"] != "code" || out["name"] != "dora" {
				t.Fatalf("%s first, %s: %d %v", first, name, code, out)
			}
		}
		if got := names(e); got != "dora" {
			t.Errorf("accounts: %s", got)
		}
	}
}

// A new entry that got a former admin's name is not that admin: neither its
// second factor nor its sessions. A rename of the entry changes nothing.
func TestAnotherEntryWithAnAccountsName(t *testing.T) {
	people := []person{{"entryUUID=1", "uid=dora,dc=lab", []string{"dora"}}}
	e := withPeople(t, &people, true, false)
	secret := e.enrol("dora")
	people[0].dn = "uid=dora,ou=moved,dc=lab"
	code, out := login(e, "dora", dirPW)
	if code != 200 || out["next"] != "code" {
		t.Fatalf("moved in the directory: %d %v", code, out)
	}
	_, out = e.call(webUID, "POST", "/api/v1/login/code", out["token"].(string), map[string]string{"code": totp.Code(secret, totp.Step(e.now))})
	tok := out["token"].(string)
	people[0].id = "entryUUID=9"
	if code, out := login(e, "dora", dirPW); code != http.StatusUnauthorized || out["message"] != loginFailed {
		t.Errorf("another entry: %d %v", code, out)
	}
	e.now = e.now.Add(RecheckEvery)
	e.s.Recheck()
	if code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil); code == 200 {
		t.Error("the session went on though the name is another entry's")
	}
	// A superuser says that it is the same person.
	if err := e.s.Accounts.ResetMFA("dora"); err != nil {
		t.Fatal(err)
	}
	e.enrol("dora")
}

// A RADIUS server gives no identity: a name that is known, with another
// domain or without one, sets no second factor up until a superuser has
// allowed it. With the gateway's second factor off nothing is at stake.
func TestANameWithAnotherDomainAtARADIUSServer(t *testing.T) {
	people := []person{}
	e := withPeople(t, &people, false, true)
	secret := e.enrol("rita")
	for _, name := range []string{"rita@lab.test", "rita@other.test"} {
		if code, out := login(e, name, dirPW); code != http.StatusUnauthorized || out["secret"] != nil {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	code, out := login(e, "rita", dirPW)
	if code != 200 || out["next"] != "code" {
		t.Fatalf("rita herself: %d %v", code, out)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/login/code", out["token"].(string), map[string]string{"code": totp.Code(secret, totp.Step(e.now))}); code != 200 {
		t.Fatalf("rita's code: %d", code)
	}
	e.enrol("ron@lab.test")
	if code, _ := login(e, "ron", dirPW); code != http.StatusUnauthorized {
		t.Errorf("ron without his domain: %d", code)
	}
	if code, out := e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "allow", "name": "rita@other.test"}); code != 200 {
		t.Fatalf("allow: %d %v", code, out)
	}
	e.enrol("rita@other.test")
	if a, _ := e.s.Accounts.Get("rita@other.test"); a.Role != accounts.RoleSuperuser || a.Source != accounts.SourceRADIUS {
		t.Errorf("%+v", a)
	}
}

// An entry that is renamed in the directory stays the same admin, with the
// same account (D361): SSH and sudo, which know the account alone, ask the
// directory for the name it has now (D364), on the other member of the
// cluster too.
func TestARenamedAdminKeepsSSHAndSudo(t *testing.T) {
	people := []person{{"entryUUID=1", "uid=dora,dc=lab", []string{"dora"}}}
	e, other := withPeople(t, &people, true, false), withPeople(t, &people, true, false)
	var wire []control.UsedCode
	for _, m := range []*env{e, other} {
		was := m.s.Backend
		m.s.Backend = func(r control.Request) (*control.Response, error) {
			switch {
			case r.Op != control.OpAccounts:
				return was(r)
			case r.Sub == control.UsedCodes:
				text, _ := json.Marshal(wire)
				return &control.Response{OK: true, Text: string(text)}, nil
			}
			var rep control.AccountsReport
			_ = json.Unmarshal([]byte(r.Text), &rep)
			if m == e {
				wire = rep.UsedCodes
			}
			return &control.Response{OK: true, Text: `{"clustered":true}`}, nil
		}
	}
	e.enrol("dora")
	e.local(200, map[string]string{"op": "key-add", "name": "dora", "key": laptopKey})
	data, _, err := e.s.Accounts.Export()
	keys, _ := e.s.Accounts.ExportKeys()
	if err == nil {
		// As a cluster: a superuser of the gateway's own is there too.
		other.create("alice", accounts.RoleSuperuser)
		own, _, _ := other.s.Accounts.Export()
		_, err = other.s.Accounts.ImportWithKeys([]byte(strings.Replace(string(own), "]", ","+strings.TrimPrefix(string(data), "["), 1)), keys, false)
	}
	if err != nil {
		t.Fatal(err)
	}
	sudo := func(m *env, name, password string) any {
		_, out := m.call(0, "POST", "/local/v1/ssh", "", map[string]string{"step": "password", "service": "sudo", "name": name, "password": password})
		return out["result"]
	}
	if e.ssh("dora", laptopKey)["result"] != "ok" || sudo(e, "dora", dirPW) != "ok" {
		t.Fatal("before the rename")
	}
	people[0].names, people[0].dn = []string{"dorothy"}, "uid=dorothy,dc=lab"
	if code, out := login(e, "dorothy", dirPW); code != 200 || out["name"] != "dora" {
		t.Fatalf("the login as dorothy: %d %v", code, out)
	}
	if _, err := e.s.AccountsSync(); err != nil {
		t.Fatal(err)
	}
	if _, err := other.s.AccountsSync(); err != nil {
		t.Fatal(err)
	}
	for which, m := range map[string]*env{"this member": e, "the other": other} {
		if out := m.ssh("dora", laptopKey); out["result"] != "ok" {
			t.Errorf("%s: SSH: %v", which, out)
		}
		if got := sudo(m, "dora", dirPW); got != "ok" {
			t.Errorf("%s: sudo: %v", which, got)
		}
		if got := sudo(m, "dora", "guess"); got != "no" {
			t.Errorf("%s: sudo with a wrong password: %v", which, got)
		}
	}
	// Failures under the new name count once, against the account.
	for i := 0; i < accounts.MaxFailures-1; i++ {
		login(e, "dorothy", "guess")
	}
	if err := e.s.Accounts.Refused("dora", here); err != nil {
		t.Errorf("after %d failures: %v", accounts.MaxFailures-1, err)
	}
	// The name goes to somebody else: that is nobody's way to root as dora.
	people[0].names = []string{"dora.x"}
	people = append(people, person{"entryUUID=2", "uid=dorothy,dc=lab", []string{"dorothy"}})
	if got := sudo(e, "dora", dirPW); got != "no" {
		t.Errorf("sudo with the password of who has the name now: %v", got)
	}
	if out := e.ssh("dora", laptopKey); out["result"] != "no" {
		t.Errorf("SSH, the name is another entry's: %v", out)
	}
}
