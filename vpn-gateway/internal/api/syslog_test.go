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

// Remote syslog through the API (D319): the candidate's settings, saved
// by an admin, read by every role that reads the configuration.
func TestSyslogAPI(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	e.create("alice", accounts.RoleAdmin)
	e.create("ro", accounts.RoleReadOnly)
	tok, _ := e.loginFully("alice")
	in := map[string]any{"enabled": true, "servers": []map[string]any{{"address": "logs.lab.test", "transport": "tls", "trusted_ca": "lab-ca"}}}
	if code, out := e.call(webUID, "PUT", "/api/v1/syslog", tok, in); code != 200 || out["saved"] != true {
		t.Fatalf("save: %d %v", code, out)
	}
	var load control.Request
	for _, r := range *asked {
		if r.Op == control.OpLoad {
			load = r
		}
	}
	if !strings.Contains(load.Text, "syslog:") || !strings.Contains(load.Text, "address: logs.lab.test") || !strings.Contains(load.Text, "trusted_ca: lab-ca") {
		t.Errorf("vgwd was given:\n%s", load.Text)
	}
	rtok, _ := e.loginFully("ro")
	if code, _ := e.call(webUID, "PUT", "/api/v1/syslog", rtok, in); code != http.StatusForbidden {
		t.Errorf("read-only saved: %d", code)
	}
	if code, out := e.call(webUID, "GET", "/api/v1/syslog", rtok, nil); code != 200 || out["servers"] == nil {
		t.Errorf("read: %d %v", code, out)
	}
}
