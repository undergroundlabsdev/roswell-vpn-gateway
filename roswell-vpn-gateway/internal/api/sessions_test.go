// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/base32"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/ldapauth"
	"roswell-vpn-gateway/internal/totp"
)

// F31 (D363): logins sent at the same moment are counted before the
// directory is asked, so that no more than the limit of them are checked.
func TestGuessesAtTheSameMomentAreEachCounted(t *testing.T) {
	for _, name := range []string{"dora", "oscar"} {
		e, d := withDirectory(t, true)
		if name == "dora" { // has an account here; oscar has none
			login(e, "dora", dirPW)
		}
		var mu sync.Mutex
		asked, open := 0, make(chan struct{})
		e.s.Directory = func(s ldapauth.Settings, n, password string, prove bool) (ldapauth.Result, string, error) {
			mu.Lock()
			defer mu.Unlock()
			if n == name {
				asked++
				mu.Unlock()
				<-open // none is answered before all are sent
				mu.Lock()
			}
			return d.check(s, n, password, prove)
		}
		var wg sync.WaitGroup
		for i := 0; i < 40; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				loginFrom(e, "198.51.100.7", name, fmt.Sprint("guess ", i))
			}()
		}
		time.Sleep(300 * time.Millisecond)
		close(open)
		wg.Wait()
		if asked != accounts.MaxFailures {
			t.Errorf("%s: %d of 40 guesses went to the directory, not %d", name, asked, accounts.MaxFailures)
		}
	}
	// The same of one address over many names.
	e, d := withDirectory(t, true)
	var mu sync.Mutex
	asked, open := 0, make(chan struct{})
	e.s.Directory = func(s ldapauth.Settings, n, password string, prove bool) (ldapauth.Result, string, error) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasPrefix(n, "name") {
			asked++
			mu.Unlock()
			<-open
			mu.Lock()
		}
		return d.check(s, n, password, prove)
	}
	var wg sync.WaitGroup
	for i := 0; i < 3*SourceFailures; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			loginFrom(e, "198.51.100.7", fmt.Sprint("name", i), "guess")
		}()
	}
	time.Sleep(300 * time.Millisecond)
	close(open)
	wg.Wait()
	if asked != SourceFailures {
		t.Errorf("%d guesses of one address were checked, not %d", asked, SourceFailures)
	}
}

// A login that is right, or that nobody could answer, counts for nothing.
func TestARightLoginOutsideIsNotCounted(t *testing.T) {
	e, d := withDirectory(t, false)
	for i := 0; i < 2*SourceFailures; i++ {
		if code, out := loginFrom(e, "198.51.100.7", "dora", dirPW); code != 200 {
			t.Fatalf("login %d: %d %v", i, code, out)
		}
	}
	d.down = true
	for i := 0; i < accounts.MaxFailures+2; i++ {
		loginFrom(e, "198.51.100.7", "dora", dirPW)
		loginFrom(e, "198.51.100.7", "oscar", dirPW)
	}
	d.down = false
	for _, name := range []string{"dora", "oscar"} {
		if code, out := loginFrom(e, "198.51.100.7", name, dirPW); code != 200 {
			t.Errorf("%s after the directory was away: %d %v", name, code, out)
		}
	}
}

func (e *env) half(name string) (string, []byte) {
	e.t.Helper()
	code, out := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": name, "password": pw, "from": "198.51.100.7"})
	if code != 200 || out["next"] != "enrol" {
		e.t.Fatalf("login: %d %v", code, out)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
	if err != nil {
		e.t.Fatal(err)
	}
	return out["token"].(string), secret
}

func (e *env) confirm(tok string, secret []byte) (int, map[string]any) {
	return e.call(webUID, "POST", "/api/v1/login/enrol", tok, map[string]string{"code": totp.Code(secret, totp.Step(e.now))})
}

// F45, F63 (D363): a login that stopped before its second factor was set up
// confirms the one it was shown, and no other.
func TestAnEnrolmentIsOfTheLoginThatWasShownIt(t *testing.T) {
	e := setup(t)
	e.create("alice", accounts.RoleSuperuser)
	old, _ := e.half("alice")
	owner, secret := e.half("alice")
	// The code of the owner's secret, sent by the login of before.
	if code, out := e.confirm(old, secret); code == 200 {
		t.Fatalf("a login confirmed a second factor it was never shown: %v", out)
	}
	if code, out := e.confirm(owner, secret); code != 200 {
		t.Fatalf("the owner: %d %v", code, out)
	}
	// Once it is in force, nothing is confirmed any more, and the half
	// logins are over.
	if err := e.s.Accounts.ResetMFA("alice"); err != nil {
		t.Fatal(err)
	}
	old, _ = e.half("alice")
	owner, secret = e.half("alice")
	if code, out := e.confirm(owner, secret); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	e.now = e.now.Add(2 * totp.Period)
	if code, out := e.confirm(old, secret); code == 200 {
		t.Fatalf("a second factor in force was confirmed again: %v", out)
	}
	if sess := e.s.sessions[old]; sess != nil {
		t.Error("the login that stopped half way lives on")
	}
}

func TestWrongEnrolmentCodesAreCounted(t *testing.T) {
	e := setup(t)
	e.create("alice", accounts.RoleSuperuser)
	tok, secret := e.half("alice")
	wrong := "000000"
	if totp.Code(secret, totp.Step(e.now)) == wrong {
		wrong = "111111"
	}
	for i := 0; i < accounts.MaxFailures; i++ {
		e.call(webUID, "POST", "/api/v1/login/enrol", tok, map[string]string{"code": wrong})
	}
	if code, out := e.confirm(tok, secret); code == 200 {
		t.Fatalf("after %d wrong codes the next one was checked: %v", accounts.MaxFailures, out)
	}
	if e.s.Accounts.Refused("alice", "198.51.100.7") == nil {
		t.Error("the wrong codes are not counted")
	}
	e.now = e.now.Add(accounts.LockoutPeriod)
	tok, secret = e.half("alice")
	if code, out := e.confirm(tok, secret); code != 200 {
		t.Errorf("15 minutes later: %d %v", code, out)
	}
}

// F34 (D363): a session alone cannot give its account, or another, a
// password, nor make an account: the password of who asks is taken again,
// and one's own is changed with the present one alone.
func TestASessionAloneOpensNoWayIn(t *testing.T) {
	e := setup(t)
	e.create("root1", accounts.RoleSuperuser)
	e.create("root2", accounts.RoleSuperuser)
	e.create("bob", accounts.RoleOperator)
	tok, _ := e.loginFully("root1")
	const newPW = "a password of the thief's"
	post := func(body map[string]string) (int, map[string]any) {
		return e.call(webUID, "POST", "/api/v1/accounts", tok, body)
	}
	for _, own := range []string{"", newPW, pw} {
		if code, _ := post(map[string]string{"action": "password", "name": "root1", "password": newPW, "own_password": own}); code == 200 {
			t.Errorf("one's own password was changed without the present one asked as such (own_password %q)", own)
		}
	}
	for _, c := range []map[string]string{
		{"action": "password", "name": "root2", "password": newPW},
		{"action": "create", "name": "eve", "role": "superuser", "password": newPW},
		{"action": "role", "name": "bob", "role": "superuser"},
		{"action": "reset-mfa", "name": "root1"},
		{"action": "allow", "name": "eve@x"},
	} {
		if code, out := post(c); code != http.StatusForbidden || out["error"] != "password" {
			t.Errorf("%s without a password: %d %v", c["action"], code, out)
		}
		c["own_password"] = "not the password"
		if code, out := post(c); code != http.StatusForbidden || out["error"] != "password" {
			t.Errorf("%s with a wrong password: %d %v", c["action"], code, out)
		}
		if err := e.s.Accounts.SetPassword("root1", pw); err != nil { // the count starts again
			t.Fatal(err)
		}
	}
	if code, out := post(map[string]string{"action": "password", "name": "root2", "password": newPW, "own_password": pw}); code != 200 {
		t.Errorf("another's password, with one's own: %d %v", code, out)
	}
	if _, err := e.s.Accounts.CheckPasswordOf("root2", newPW, here); err != nil {
		t.Errorf("root2's new password: %v", err)
	}
	// root on the gateway is asked nothing.
	if code, out := e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "password", "name": "root1", "password": newPW}); code != 200 {
		t.Errorf("root: %d %v", code, out)
	}
}

// F47 (D363): what one changes on one's own account in the list ends the
// other sessions of it, and another role ends this one too.
func TestChangingOnesOwnAccountEndsItsOtherSessions(t *testing.T) {
	e := setup(t)
	e.create("root1", accounts.RoleSuperuser)
	e.create("root2", accounts.RoleSuperuser)
	stolen, secret := e.loginFully("root1")
	e.now = e.now.Add(2 * totp.Period)
	_, out := login(e, "root1", pw)
	_, out = e.call(webUID, "POST", "/api/v1/login/code", out["token"].(string), map[string]string{"code": totp.Code(secret, totp.Step(e.now))})
	tok := out["token"].(string)
	alive := func(tok string) bool {
		code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil)
		return code == 200
	}
	if code, out := e.call(webUID, "POST", "/api/v1/accounts", tok, map[string]string{"action": "reset-mfa", "name": "root1", "own_password": pw}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if alive(stolen) || !alive(tok) {
		t.Errorf("after the reset: the other session lives %v, this one %v", alive(stolen), alive(tok))
	}
	if code, out := e.call(webUID, "POST", "/api/v1/accounts", tok, map[string]string{"action": "role", "name": "root1", "role": "read-only", "own_password": pw}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if alive(tok) {
		t.Error("a session kept the role its account gave up")
	}
}

// F55 (D363): who is logged in hashes passwords in the same turns a login
// does, and not at all while the account's are refused.
func TestHashesOfSessionsTakeTurns(t *testing.T) {
	e := setup(t)
	e.create("root1", accounts.RoleSuperuser)
	tok, _ := e.loginFully("root1")
	calls := map[string]func(password string) (int, map[string]any){
		"own password": func(p string) (int, map[string]any) {
			return e.call(webUID, "POST", "/api/v1/password", tok, map[string]string{"old": p, "new": pw})
		},
		"bundle": func(p string) (int, map[string]any) {
			return e.call(webUID, "POST", "/api/v1/bundle/export", tok, map[string]string{"password": p, "passphrase": "x"})
		},
		"accounts": func(p string) (int, map[string]any) {
			return e.call(webUID, "POST", "/api/v1/accounts", tok, map[string]string{"action": "reset-mfa", "name": "root1", "own_password": p})
		},
	}
	wait := hashWait
	defer func() { hashWait = wait }()
	hashWait = time.Millisecond
	h := e.s.limits().hashing
	for len(h) < cap(h) {
		h <- struct{}{}
	}
	for what, call := range calls {
		if code, out := call(pw); code != http.StatusServiceUnavailable || out["error"] != "busy" {
			t.Errorf("%s: no turn was taken: %d %v", what, code, out)
		}
	}
	// Refused unchecked: nothing is hashed, so nothing waits for a turn.
	for i := 0; i < accounts.MaxFailures; i++ {
		_, _ = e.s.Accounts.CheckPasswordOf("root1", "wrong", here)
	}
	for what, call := range calls {
		if code, out := call(pw); code != http.StatusTooManyRequests {
			t.Errorf("%s while refused: %d %v", what, code, out)
		}
	}
	// A new password that cannot be one costs nothing either.
	if code, out := e.call(webUID, "POST", "/api/v1/password", tok, map[string]string{"old": pw, "new": "short"}); code != http.StatusBadRequest {
		t.Errorf("a short password: %d %v", code, out)
	}
}
