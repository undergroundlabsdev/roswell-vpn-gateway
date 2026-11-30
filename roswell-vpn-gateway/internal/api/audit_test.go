// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"bytes"
	"log"
	"regexp"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
)

// Logins and account changes are audit lines (D319): "audit: <who> from
// <where>: <what>", one line each, whatever the name holds.
func TestAuditLines(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(log.Writer())
	e := setup(t)
	e.create("alice", accounts.RoleAdmin)
	e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "bob\nfake", "password": "nope-nope-nope"})
	tok, _ := e.loginFully("alice")
	e.call(webUID, "POST", "/api/v1/logout", tok, nil)
	for _, want := range []string{
		`audit: root from the gateway: account alice: created, role admin`,
		`audit: bob\?fake from [^ ]+: login refused: wrong name or password`,
		`audit: alice from [^ ]+: login: password accepted`,
		`audit: alice from [^ ]+: login done, a second factor was set up, role admin`,
		`audit: alice from [^ ]+: logout`,
	} {
		if !regexp.MustCompile(want).Match(buf.Bytes()) {
			t.Errorf("no line %q in:\n%s", want, buf.String())
		}
	}
}
