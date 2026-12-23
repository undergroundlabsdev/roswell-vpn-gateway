// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/ratelimit"
)

func loginFrom(e *env, from, name, password string) (int, map[string]any) {
	return e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": name, "password": password, "from": from})
}

// F4 (D361): a host without an account that sends wrong passwords closes
// the way for itself alone, for an account of
// the gateway's own, one of a directory's admin, and a name of the
// directory that has none here yet. What is said is that: logins from an
// address are refused, not that the account is locked.
func TestWrongPasswordsCloseOneAddressOnly(t *testing.T) {
	e, _ := withDirectory(t, true)
	e.create("alice", accounts.RoleSuperuser)
	e.loginFully("alice")
	if code, _ := loginFrom(e, "198.51.100.20", "dora", dirPW); code != 200 {
		t.Fatal("dora's first login")
	}
	var said bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&said)
	const bad, good = "198.51.100.7", "198.51.100.8"
	right := map[string]string{"alice": pw, "dora": dirPW, "oscar": dirPW}
	for name, password := range right {
		for i := 0; i < accounts.MaxFailures; i++ {
			loginFrom(e, bad, name, "guess")
		}
		code, out := loginFrom(e, bad, name, password)
		if msg := fmt.Sprint(out["message"]); code != http.StatusUnauthorized || !strings.Contains(msg, "the gateway refuses logins to this account from your address") || strings.Contains(msg, "locked") {
			t.Errorf("%s, from where the guesses came: %d %v", name, code, out)
		}
		if code, out := loginFrom(e, good, name, password); code != 200 {
			t.Errorf("%s, from another address: %d %v", name, code, out)
		}
	}
	if text := said.String(); !strings.Contains(text, "audit: alice from 198.51.100.7: login refused: wrong name or password; from now on logins to this account from this address are refused for 15 minutes after 5 failed ones") ||
		!strings.Contains(text, "audit: alice from 198.51.100.7: login refused: unchecked, logins to this account from this address are refused") || strings.Contains(text, "is locked") {
		t.Errorf("the log:\n%s", text)
	}
	// A key is no guess: SSH, which takes nothing else (D362), and sudo go
	// on, from that address too.
	e.local(200, map[string]string{"op": "key-add", "name": "alice", "key": laptopKey})
	if out := e.ssh("alice", laptopKey); out["result"] != "ok" {
		t.Errorf("SSH: %v", out)
	}
	if _, out := e.call(0, "POST", "/local/v1/ssh", "", map[string]string{"step": "password", "service": "sudo", "name": "alice", "password": pw}); out["result"] != "ok" {
		t.Errorf("sudo: %v", out)
	}
	// The Accounts page and "vgw admin list" say which address.
	_, list := e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "list"})
	for _, x := range list["accounts"].([]any) {
		a := x.(map[string]any)
		if a["name"] != "alice" {
			continue
		}
		if r, _ := a["refused"].([]any); len(r) != 1 || r[0].(map[string]any)["address"] != bad || a["held_until"] != nil {
			t.Errorf("alice is listed with %v", a)
		}
	}
	// It ends by itself.
	e.now = e.now.Add(accounts.LockoutPeriod)
	if code, _ := loginFrom(e, bad, "alice", pw); code != 200 {
		t.Errorf("after 15 minutes: %d", code)
	}
}

// Guesses from many addresses are bounded together, for names of every
// kind, and hold up nobody where they logged in from before.
func TestWrongPasswordsFromManyAddresses(t *testing.T) {
	e, d := withDirectory(t, false)
	const home, elsewhere = "192.0.2.5", "192.0.2.6"
	if code, _ := loginFrom(e, home, "dora", dirPW); code != 200 {
		t.Fatal("dora's first login")
	}
	for _, name := range []string{"dora", "oscar"} {
		asked := 0
		for a := 0; a < 30; a++ {
			for i := 0; i < accounts.MaxFailures; i++ {
				d.asked = nil
				loginFrom(e, fmt.Sprintf("198.51.100.%d", a), name, "guess")
				if strings.Contains(strings.Join(d.asked, " "), name) {
					asked++
				}
			}
		}
		if asked != ratelimit.HoldFailures {
			t.Errorf("%s: %d of 150 guesses went to the directory, not %d", name, asked, ratelimit.HoldFailures)
		}
		if code, _ := loginFrom(e, elsewhere, name, dirPW); code != http.StatusUnauthorized {
			t.Errorf("%s, from a new address: %d", name, code)
		}
	}
	if code, out := loginFrom(e, home, "dora", dirPW); code != 200 {
		t.Errorf("dora, from where she logs in: %d %v", code, out)
	}
	e.now = e.now.Add(ratelimit.HoldFirst + time.Second)
	for _, name := range []string{"dora", "oscar"} {
		if code, out := loginFrom(e, elsewhere, name, dirPW); code != 200 {
			t.Errorf("%s, from a new address after the wait: %d %v", name, code, out)
		}
	}
}
