// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/platform"
)

// What the PAM module hands over: fields ended by NUL, in a fixed order;
// what it is told back: one line (D321).
func TestFieldsAndLine(t *testing.T) {
	in, err := parse([]byte("password\x00sudo\x00alice\x00pass\x00word\"\\\x00x\x00198.51.100.9\x00\x00\x00"))
	if err == nil {
		t.Fatalf("a password with a NUL in it was read: %+v", in)
	}
	in, err = parse([]byte("password\x00sudo\x00alice\x00a pass \"word\\\x00198.51.100.9\x00\x00\x00"))
	if err != nil || in["name"] != "alice" || in["password"] != "a pass \"word\\" || in["from"] != "198.51.100.9" || in["step"] != "password" {
		t.Fatalf("%+v %v", in, err)
	}
	for _, c := range []struct {
		a    answer
		want string
	}{
		{answer{Result: "ok", Role: "admin"}, "ok admin\n"},
		{answer{Result: "no", Message: "set up\nthe second factor"}, "no set up the second factor\n"},
		{answer{}, "down\n"},
		{answer{Result: "skip"}, "skip\n"},
	} {
		if got := c.a.line(); got != c.want {
			t.Errorf("%+v: %q", c.a, got)
		}
	}
}

// The helper, the PAM module and the API server of 1.11 and of 1.12 meet
// while a gateway is upgraded, or goes back (D364). Both modules are
// understood, and the API server of 1.11, which refuses a field it does not
// know, is sent none.
func TestWithAnAPIServerOfBefore(t *testing.T) {
	for what, fields := range map[string][]string{
		"sudo, the module of 1.11": {"password", "sudo", "alice", "pass", "", "", ""},
		"SSH, the module of 1.11":  {"code", "sshd", "alice", "", "198.51.100.9", "ticket", "123456"},
		"sudo":                     {"password", "sudo", "alice", "pass", "", "", ""},
		"sudo, an empty key":       {"password", "sudo", "alice", "pass", "", "", "", ""},
		"SSH with a code":          {"code", "sshd", "alice", "", "198.51.100.9", "ticket", "123456"},
	} {
		in, err := parse([]byte(strings.Join(fields, "\x00") + "\x00"))
		if err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		// As the API server of 1.11.3 reads it.
		var old struct{ Step, Service, Name, Password, From, Ticket, Code string }
		dec := json.NewDecoder(bytes.NewReader(question(in)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&old); err != nil || old.Step != fields[0] || old.Service != fields[1] || old.Name != "alice" || old.Password != fields[3] || old.Ticket != fields[5] || old.Code != fields[6] {
			t.Errorf("%s: %v %+v", what, err, old)
		}
	}
	in, err := parse([]byte("session\x00sshd\x00alice\x00\x00198.51.100.9\x00\x00\x00publickey ssh-ed25519 AAAA\x00"))
	if err != nil || in["key"] != "publickey ssh-ed25519 AAAA" {
		t.Errorf("%v %v", in, err)
	}
	if got := (answer{Result: "code", Ticket: "t1"}).line(); got != "code t1\n" {
		t.Errorf("%q", got)
	}
	if g := groupOf("code"); g != platform.LoginGroup {
		t.Errorf("the code: %s", g)
	}
}

// Whom a question is about (D322, D362). sudo: only the Linux accounts
// vgwd made, so that the setup wizard's admin, whose name is the gateway's
// account admin too, keeps the system's own password. sshd: every account
// whose keys are the gateway's, that admin included.
func TestWhoIsTheGateways(t *testing.T) {
	if g := groupOf("password"); g != platform.LoginGroup {
		t.Errorf("sudo: %s", g)
	}
	for _, step := range []string{"account", "session"} {
		if g := groupOf(step); g != platform.KeyGroup {
			t.Errorf("sshd, %s: %s", step, g)
		}
	}
	if member("nobody-of-that-name", platform.KeyGroup) || member("root", "no-group-of-that-name") {
		t.Error("a member of nothing")
	}
}
