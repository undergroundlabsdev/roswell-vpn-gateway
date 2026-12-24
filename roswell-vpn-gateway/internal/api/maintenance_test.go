// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
)

// Maintenance through the API (D374): the schedule of the updates is a
// setting of the candidate, for an admin; Check Now is an operator's;
// Install Updates, Restart and Shut Down are a superuser's, with the
// password of the account again.
func TestMaintenanceAPI(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	inner := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		switch r.Op {
		case control.OpUpdates:
			*asked = append(*asked, r)
			return &control.Response{OK: true, Updates: &control.Updates{Total: 2, Security: 1, Packages: []string{"libc6", "tzdata"}}}, nil
		case control.OpPower:
			*asked = append(*asked, r)
			return &control.Response{OK: true, Text: "The gateway restarts in a few seconds."}, nil
		}
		return inner(r)
	}
	last := func() control.Request { return (*asked)[len(*asked)-1] }
	e.create("root2", accounts.RoleSuperuser)
	e.create("alice", accounts.RoleAdmin)
	e.create("olga", accounts.RoleOperator)
	e.create("rita", accounts.RoleReadOnly)
	stok, _ := e.loginFully("root2")
	atok, _ := e.loginFully("alice")
	otok, _ := e.loginFully("olga")
	rtok, _ := e.loginFully("rita")

	// Read: the defaults of a schedule that is not set, and the state.
	code, out := e.call(webUID, "GET", "/api/v1/updates", rtok, nil)
	sched, _ := out["schedule"].(map[string]any)
	if code != 200 || sched["enabled"] != false || sched["schedule"] != "daily" || sched["time"] != "03:00" || out["state"].(map[string]any)["total"] != float64(2) {
		t.Fatalf("read: %d %v", code, out)
	}

	// An admin saves the schedule into the candidate.
	in := map[string]any{"enabled": true, "schedule": "weekly", "weekday": "sunday", "time": "03:30", "install": "all", "restart": "when-necessary"}
	if code, out = e.call(webUID, "PUT", "/api/v1/updates", atok, in); code != 200 || out["saved"] != true {
		t.Fatalf("save: %d %v", code, out)
	}
	var load control.Request
	for _, r := range *asked {
		if r.Op == control.OpLoad {
			load = r
		}
	}
	if !strings.Contains(load.Text, "updates:\n  enabled: true\n  schedule: weekly\n  weekday: sunday\n  time: \"03:30\"\n  install: all\n  restart: when-necessary\n") {
		t.Fatalf("the candidate:\n%s", load.Text)
	}
	if code, _ = e.call(webUID, "PUT", "/api/v1/updates", otok, in); code != http.StatusForbidden {
		t.Fatalf("an operator saved the schedule: %d", code)
	}

	// Check Now: an operator can.
	if code, _ = e.call(webUID, "POST", "/api/v1/updates/check", otok, map[string]any{}); code != 200 || last().Sub != "check" {
		t.Fatalf("check: %d %+v", code, last())
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/updates/check", rtok, map[string]any{}); code != http.StatusForbidden {
		t.Fatalf("read-only checked: %d", code)
	}

	// Install, restart and shut down: a superuser, with the password.
	for _, c := range []struct {
		path string
		body map[string]any
		op   string
		sub  string
	}{
		{"/api/v1/updates/install", map[string]any{}, control.OpUpdates, "install"},
		{"/api/v1/system/power", map[string]any{"action": "restart"}, control.OpPower, "restart"},
		{"/api/v1/system/power", map[string]any{"action": "shutdown"}, control.OpPower, "shutdown"},
	} {
		n := len(*asked)
		if code, _ = e.call(webUID, "POST", c.path, atok, c.body); code != http.StatusForbidden || len(*asked) != n {
			t.Errorf("%s by an admin: %d", c.path, code)
		}
		if code, out = e.call(webUID, "POST", c.path, stok, c.body); code != http.StatusForbidden || out["error"] != "password" || len(*asked) != n {
			t.Errorf("%s without the password: %d %v", c.path, code, out)
		}
		c.body["password"] = "not the password"
		if code, _ = e.call(webUID, "POST", c.path, stok, c.body); code != http.StatusForbidden || len(*asked) != n {
			t.Errorf("%s with a wrong password: %d", c.path, code)
		}
		c.body["password"] = pw
		code, out = e.call(webUID, "POST", c.path, stok, c.body)
		if r := last(); code != 200 || out["ok"] != true || r.Op != c.op || r.Sub != c.sub || r.By != "root2" || r.Role != accounts.RoleSuperuser {
			t.Errorf("%s: %d %v %+v", c.path, code, out, r)
		}
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/system/power", stok, map[string]any{"action": "halt", "password": pw}); code != http.StatusBadRequest {
		t.Errorf("an unknown action: %d", code)
	}
}
