// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"path/filepath"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
)

// A gateway without any account: nothing logs in; the one command that
// makes an account works, and its login sets the second factor up and
// confirms the conversion (D362).
func TestTheFirstAccountFromTheCommandLine(t *testing.T) {
	e := setup(t)
	confirmed := 0
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op == control.OpConfirm && r.Sub == control.ConfirmConversion {
			confirmed++
		}
		return &control.Response{OK: true}, nil
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "admin", "password": pw}); code != 401 || confirmed != 0 {
		t.Fatalf("a login on a gateway without accounts: %d, confirmed %d", code, confirmed)
	}
	if code, out := e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "list"}); code != 200 || len(out["accounts"].([]any)) != 0 {
		t.Fatalf("accounts of a new gateway: %d %v", code, out)
	}
	e.create("admin", accounts.RoleSuperuser)
	if tok, _ := e.loginFully("admin"); confirmed != 1 {
		t.Fatalf("the login did not confirm the conversion (%d)", confirmed)
	} else if code, _ := e.call(webUID, "GET", "/api/v1/accounts", tok, nil); code != 200 {
		t.Fatalf("the first superuser: %d", code)
	}
}

// An account whose password was given out with the product by an earlier
// release is shown as one without a password, and logs in as nobody; the
// way to a login is a password set by root on the gateway (D362).
func TestAnAccountWithoutAPassword(t *testing.T) {
	e := setup(t)
	e.create("gf", accounts.RoleSuperuser)
	// As the other member of a cluster, on an earlier release, sends it.
	other, err := accounts.Open(filepath.Join(t.TempDir(), "other.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.Iterations = 1000
	if err := other.Create("admin", accounts.RoleSuperuser, pw); err != nil {
		t.Fatal(err)
	}
	data, _, err := other.Export()
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.Replace(string(data), `"created":`, `"must_change":true,"created":`, 1))
	if _, err := e.s.Accounts.Import(data); err != nil {
		t.Fatal(err)
	}
	if code, out := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "admin", "password": pw}); code != 401 {
		t.Fatalf("login: %d %v", code, out)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/login/password", "", map[string]string{"password": pw}); code != 404 {
		t.Errorf("the step for choosing a password at the login is still there: %d", code)
	}
	_, out := e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "list"})
	if a := out["accounts"].([]any)[0].(map[string]any); a["name"] != "admin" || a["no_password"] != true {
		t.Errorf("the list does not say so: %v", a)
	}
	if code, out := e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "password", "name": "admin", "password": pw + "2"}); code != 200 {
		t.Fatalf("password: %d %v", code, out)
	}
	if code, out := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "admin", "password": pw + "2"}); code != 200 || out["next"] != "enrol" {
		t.Errorf("login after the password was set: %d %v", code, out)
	}
}
