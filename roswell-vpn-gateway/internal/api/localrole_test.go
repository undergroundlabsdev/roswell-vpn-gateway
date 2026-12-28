// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"testing"

	"roswell-vpn-gateway/internal/accounts"
)

// Root on the gateway changes the role of an account ("vgw admin role",
// D392): before, only the web interface could.
func TestRootChangesTheRoleOfAnAccount(t *testing.T) {
	e := setup(t)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	if code, out := e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "role", "name": "alice", "role": accounts.RoleOperator}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	a, err := e.s.Accounts.Get("alice")
	if err != nil || a.Role != accounts.RoleOperator {
		t.Fatalf("the role is %q (%v)", a.Role, err)
	}
	// The sessions of the account had the role of before, and are over.
	if code, _ := e.call(webUID, "GET", "/api/v1/vpn", tok, nil); code != 401 {
		t.Errorf("the session of before the change still works: %d", code)
	}
	if code, _ := e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "role", "name": "alice", "role": "owner"}); code != 400 {
		t.Errorf("a role that does not exist: %d", code)
	}
	if code, _ := e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "role", "name": "nobody", "role": accounts.RoleAdmin}); code != 400 {
		t.Errorf("an account that does not exist: %d", code)
	}
}
