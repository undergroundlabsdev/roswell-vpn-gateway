// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"testing"
)

// What the PAM module hands over: fields ended by NUL, in a fixed order;
// what it is told back: one line (D321).
func TestFieldsAndLine(t *testing.T) {
	in, err := parse([]byte("password\x00sshd\x00alice\x00pass\x00word\"\\\x00198.51.100.9\x00\x00\x00"))
	if err == nil {
		t.Fatalf("a password with a NUL in it was read: %+v", in)
	}
	in, err = parse([]byte("password\x00sshd\x00alice\x00a pass \"word\\\x00198.51.100.9\x00\x00\x00"))
	if err != nil || in["name"] != "alice" || in["password"] != "a pass \"word\\" || in["from"] != "198.51.100.9" || in["step"] != "password" {
		t.Fatalf("%+v %v", in, err)
	}
	for _, c := range []struct {
		a    answer
		want string
	}{
		{answer{Result: "ok", Role: "admin"}, "ok admin\n"},
		{answer{Result: "code", Ticket: "abc"}, "code abc\n"},
		{answer{Result: "no", Message: "set up\nthe second factor"}, "no set up the second factor\n"},
		{answer{}, "no the gateway's API server did not answer\n"},
		{answer{Result: "skip"}, "skip\n"},
	} {
		if got := c.a.line(); got != c.want {
			t.Errorf("%+v: %q", c.a, got)
		}
	}
}

// Only the Linux accounts vgwd made for SSH, those in its group, are the
// gateway's to decide (D322). The wizard's operating system user admin
// shares its name with the gateway's account admin, which has no second
// factor until a first login in the browser: over SSH it keeps the
// system's own password, as on the console, so that "vgw-init confirm"
// over SSH works after an install.
func TestOnlyTheGatewaysLinuxAccounts(t *testing.T) {
	member := func(name string) bool { return name == "alice" }
	pw := map[string]string{"step": "password", "name": "admin"}
	if !skip(pw, member) {
		t.Error("the system's own admin was handed to the gateway")
	}
	pw["name"] = "alice"
	if skip(pw, member) {
		t.Error("an account vgwd made was not handed to the gateway")
	}
	// The code step comes only after a password step that was handed over.
	if skip(map[string]string{"step": "code", "name": "admin"}, member) {
		t.Error("the code step was skipped")
	}
}
