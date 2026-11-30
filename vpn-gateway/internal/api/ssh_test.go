// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/totp"
)

// SSH with the gateway's accounts (D321): root on the gateway (sshd's PAM
// module, through vgw-auth) asks; the password, then the code, as in the
// browser; superusers alone (an admin with sudo would be root, which an
// admin is not: D322); sudo asks the password alone.
func TestSSHLogin(t *testing.T) {
	e := setup(t)
	configBackend(e)
	e.create("alice", accounts.RoleSuperuser)
	e.create("oscar", accounts.RoleOperator)
	e.create("newbie", accounts.RoleSuperuser)
	e.create("adam", accounts.RoleAdmin)
	_, secret := e.loginFully("alice")
	e.loginFully("oscar")
	e.loginFully("adam")
	ask := func(body map[string]string) map[string]any {
		t.Helper()
		code, out := e.call(0, "POST", "/local/v1/ssh", "", body)
		if code != 200 {
			t.Fatalf("%v: %d %v", body, code, out)
		}
		return out
	}
	out := ask(map[string]string{"step": "password", "service": "sshd", "name": "alice", "password": pw, "from": "198.51.100.9"})
	ticket, _ := out["ticket"].(string)
	if out["result"] != "code" || ticket == "" {
		t.Fatalf("password: %v", out)
	}
	// A code of a later step: the one of the enrolment is used already.
	e.now = e.now.Add(30 * time.Second)
	out = ask(map[string]string{"step": "code", "ticket": ticket, "code": totp.Code(secret, totp.Step(e.now))})
	if out["result"] != "ok" || out["role"] != "superuser" {
		t.Fatalf("code: %v", out)
	}
	if out := ask(map[string]string{"step": "code", "ticket": ticket, "code": totp.Code(secret, totp.Step(e.now))}); out["result"] != "no" {
		t.Errorf("a ticket used twice: %v", out)
	}
	if out := ask(map[string]string{"step": "password", "service": "sshd", "name": "alice", "password": "wrong-password!", "from": "198.51.100.9"}); out["result"] != "no" {
		t.Errorf("a wrong password: %v", out)
	}
	if out := ask(map[string]string{"step": "password", "service": "sshd", "name": "oscar", "password": pw, "from": "198.51.100.9"}); out["result"] != "no" {
		t.Errorf("an operator: %v", out)
	}
	if out := ask(map[string]string{"step": "password", "service": "sshd", "name": "adam", "password": pw, "from": "198.51.100.9"}); out["result"] != "no" {
		t.Errorf("an admin: %v", out)
	}
	if out := ask(map[string]string{"step": "password", "service": "sshd", "name": "newbie", "password": pw, "from": "198.51.100.9"}); out["result"] != "no" || out["message"] == "" {
		t.Errorf("no second factor yet: %v", out)
	}
	if out := ask(map[string]string{"step": "password", "service": "sudo", "name": "alice", "password": pw}); out["result"] != "ok" {
		t.Errorf("sudo: %v", out)
	}
	// sudo -i has a PAM service of its own in Debian 13.
	if out := ask(map[string]string{"step": "password", "service": "sudo-i", "name": "alice", "password": pw}); out["result"] != "ok" {
		t.Errorf("sudo -i: %v", out)
	}
	// sudo asks no code: an account with none set up yet may use it.
	if out := ask(map[string]string{"step": "password", "service": "sudo", "name": "newbie", "password": pw}); out["result"] != "ok" {
		t.Errorf("sudo, no second factor yet: %v", out)
	}
	// Wrong sudo passwords lock that account alone, not every admin's sudo.
	for i := 0; i < SourceFailures+1; i++ {
		who := []string{"newbie", "oscar"}[i%2]
		ask(map[string]string{"step": "password", "service": "sudo", "name": who, "password": "wrong-password!"})
	}
	if out := ask(map[string]string{"step": "password", "service": "sudo", "name": "alice", "password": pw}); out["result"] != "ok" {
		t.Errorf("sudo of another account after wrong ones: %v", out)
	}
	if out := ask(map[string]string{"step": "password", "service": "sudo", "name": "oscar", "password": pw}); out["result"] != "no" {
		t.Errorf("sudo, an operator: %v", out)
	}
	if out := ask(map[string]string{"step": "password", "service": "sudo", "name": "adam", "password": pw}); out["result"] != "no" {
		t.Errorf("sudo, an admin: %v", out)
	}
	// A name the gateway has no account for is not the gateway's: the
	// system's own passwords decide, as before (a Debian user).
	for _, svc := range []string{"sshd", "sudo"} {
		if out := ask(map[string]string{"step": "password", "service": svc, "name": "debian", "password": "anything-at-all"}); out["result"] != "skip" {
			t.Errorf("%s, no account: %v", svc, out)
		}
	}
	if code, _ := e.call(webUID, "POST", "/local/v1/ssh", "", map[string]string{"step": "password"}); code != http.StatusForbidden {
		t.Errorf("the web server asked: %d", code)
	}
}
