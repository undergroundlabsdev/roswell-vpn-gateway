// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/base32"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/totp"
)

// The first login with the password that was given out can choose a new
// one and do nothing else (D253).
func TestInitialPasswordMustBeChanged(t *testing.T) {
	e := setup(t)
	if made, err := e.s.Accounts.Seed(); err != nil || !made {
		t.Fatalf("seed: %v %v", made, err)
	}
	code, out := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": accounts.InitialName, "password": accounts.InitialPassword})
	if code != 200 || out["next"] != "password" {
		t.Fatalf("login: %d %v", code, out)
	}
	tok := out["token"].(string)
	// Nothing is open to this session: not the pages, not the next steps.
	for _, path := range []string{"/api/v1/overview", "/api/v1/vpn"} {
		if code, _ := e.call(webUID, "GET", path, tok, nil); code != 401 {
			t.Errorf("%s with a password still to change: %d", path, code)
		}
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/login/code", tok, map[string]string{"code": "000000"}); code != 401 {
		t.Errorf("the code step was open: %d", code)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/login/enrol", tok, map[string]string{"code": "000000"}); code != 401 {
		t.Errorf("the set-up step was open: %d", code)
	}
	// The same password again, and one too short, are refused.
	for _, bad := range []string{accounts.InitialPassword, "short"} {
		if code, out := e.call(webUID, "POST", "/api/v1/login/password", tok, map[string]string{"password": bad}); code != 422 || out["error"] != "password_refused" {
			t.Errorf("%q: %d %v", bad, code, out)
		}
	}
	// A new one goes on to the second factor, as a first login does.
	code, out = e.call(webUID, "POST", "/api/v1/login/password", tok, map[string]string{"password": pw})
	if code != 200 || out["next"] != "enrol" || out["name"] != accounts.InitialName {
		t.Fatalf("new password: %d %v", code, out)
	}
	if code, _ := e.call(webUID, "GET", "/api/v1/overview", tok, nil); code != 401 {
		t.Errorf("open before the second factor: %d", code)
	}
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
	if code, out := e.call(webUID, "POST", "/api/v1/login/enrol", tok, map[string]string{"code": totp.Code(secret, totp.Step(e.now))}); code != 200 {
		t.Fatalf("enrol: %d %v", code, out)
	}
	// The step cannot be used again, and the old password is dead.
	if code, _ := e.call(webUID, "POST", "/api/v1/login/password", tok, map[string]string{"password": "yet-another-password"}); code != 401 {
		t.Errorf("the step stayed open: %d", code)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": accounts.InitialName, "password": accounts.InitialPassword}); code != 401 {
		t.Errorf("the password that was given out still works: %d", code)
	}
	if code, out := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": accounts.InitialName, "password": pw}); code != 200 || out["next"] != "code" {
		t.Errorf("the new password: %d %v", code, out)
	}
	// An account made by an admin is not asked to change anything.
	e.create("bob", "admin")
	if code, out := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "bob", "password": pw}); code != 200 || out["next"] != "enrol" {
		t.Errorf("an ordinary account: %d %v", code, out)
	}
}
