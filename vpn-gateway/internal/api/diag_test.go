// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
)

// Who may run which troubleshooting tool (D261): the tables every role
// that sees the status; sending and recording packets the operator and above.
func TestTroubleshootingRoles(t *testing.T) {
	e := setup(t)
	var asked []string
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op == control.OpDiag {
			asked = append(asked, r.Diag.Tool)
			return &control.Response{OK: true, Diag: &control.Diag{Output: "ran"}, Data: []byte("pcap")}, nil
		}
		return &control.Response{OK: true}, nil
	}
	read := []string{"neighbors", "counters", "route"}
	// The logs, and what to pick them by, are for every role: the
	// auditor's work is the logs (D319).
	logs := []string{"choices", "ike-log", "audit-log", "system-log"}
	act := []string{"ping", "traceroute", "capture", "capture-last", "capture-file", "capture-delete"}
	tokens := map[string]string{}
	for name, role := range map[string]string{"su": accounts.RoleSuperuser, "adm": accounts.RoleAdmin, "op": accounts.RoleOperator, "ro": accounts.RoleReadOnly, "au": accounts.RoleAuditor} {
		e.create(name, role)
		tok, _ := e.loginFully(name)
		tokens[name] = tok
		for _, tool := range read {
			want := http.StatusOK
			if role == accounts.RoleAuditor {
				want = http.StatusForbidden
			}
			if code, _ := e.call(webUID, "POST", "/api/v1/troubleshooting/"+tool, tok, map[string]any{}); code != want {
				t.Errorf("%s, %s: %d", role, tool, code)
			}
		}
		for _, tool := range logs {
			if code, _ := e.call(webUID, "POST", "/api/v1/troubleshooting/"+tool, tok, map[string]any{}); code != http.StatusOK {
				t.Errorf("%s, %s: %d", role, tool, code)
			}
		}
		for _, tool := range act {
			want := http.StatusOK
			if role == accounts.RoleReadOnly || role == accounts.RoleAuditor {
				want = http.StatusForbidden
			}
			code, out := e.call(webUID, "POST", "/api/v1/troubleshooting/"+tool, tok, map[string]any{"target": "10.0.0.1"})
			if code != want {
				t.Errorf("%s, %s: %d", role, tool, code)
			}
			// The file goes with the answer of capture-file only.
			if _, has := out["file"]; code == http.StatusOK && has != (tool == "capture-file") {
				t.Errorf("%s, %s: file %v", role, tool, has)
			}
		}
		if code, _ := e.call(webUID, "POST", "/api/v1/troubleshooting/shell", tok, map[string]any{}); code != http.StatusNotFound {
			t.Errorf("%s, a tool there is not: %d", role, code)
		}
	}
	// The tool of the address is the one run, whatever the body says.
	asked = nil
	tok := tokens["ro"]
	if code, _ := e.call(webUID, "POST", "/api/v1/troubleshooting/counters", tok, map[string]any{"tool": "capture"}); code != http.StatusOK || len(asked) != 1 || asked[0] != "counters" {
		t.Errorf("a tool named in the body: %d %v", code, asked)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/troubleshooting/ping", "", map[string]any{}); code != http.StatusUnauthorized {
		t.Errorf("without a login: %d", code)
	}
}
