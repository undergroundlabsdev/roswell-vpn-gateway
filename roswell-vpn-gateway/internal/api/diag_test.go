// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"fmt"
	"net/http"
	"strings"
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

// F38 (D363): a capture on a management interface holds other admins'
// logins at RADIUS and TACACS+ servers: it is for superusers, whatever the
// body says, and also when the other member of the cluster, on an earlier
// release, would hand it out.
func TestCapturesOnManagementAreForSuperusers(t *testing.T) {
	e := setup(t)
	var asked []control.DiagRequest
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op == control.OpDiag {
			asked = append(asked, *r.Diag)
			return &control.Response{OK: true, Diag: &control.Diag{Capture: &control.DiagCaptureNote{Interface: "Mgmt-02", Text: "packets"}}, Data: []byte("pcap")}, nil
		}
		return &control.Response{OK: true}, nil
	}
	for name, role := range map[string]string{"su": accounts.RoleSuperuser, "adm": accounts.RoleAdmin, "op": accounts.RoleOperator} {
		super := role == accounts.RoleSuperuser
		e.create(name, role)
		tok, _ := e.loginFully(name)
		for _, label := range []string{"Mgmt", "Mgmt-02"} {
			asked = nil
			code, out := e.call(webUID, "POST", "/api/v1/troubleshooting/capture", tok, map[string]any{"interface": label, "superuser": true})
			if (code == http.StatusOK) != super || (len(asked) == 1) != super || super && !asked[0].Superuser {
				t.Errorf("%s captures on %s: %d %v, asked %+v", role, label, code, out, asked)
			}
		}
		code, out := e.call(webUID, "POST", "/api/v1/troubleshooting/capture-last", tok, map[string]any{})
		if text := fmt.Sprint(out); code != http.StatusOK || strings.Contains(text, "packets") != super {
			t.Errorf("%s, the last one: %d %s", role, code, text)
		}
		if code, _ := e.call(webUID, "POST", "/api/v1/troubleshooting/capture-file", tok, map[string]any{}); (code == http.StatusOK) != super {
			t.Errorf("%s, its file: %d", role, code)
		}
		asked = nil
		e.call(webUID, "POST", "/api/v1/troubleshooting/capture", tok, map[string]any{"interface": "IN-0001", "superuser": true})
		if len(asked) != 1 || asked[0].Superuser != super {
			t.Errorf("%s on IN-0001: %+v", role, asked)
		}
	}
}
