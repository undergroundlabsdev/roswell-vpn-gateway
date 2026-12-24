// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
)

// The domain name of a gateway (D376) is saved with the part "names". A
// request without the keys domain and no_domain keeps what is set, so a
// client of an earlier release does not remove the domain. The answer
// also gives the domain that the system has now.
func TestDomainIsSavedInTheCandidate(t *testing.T) {
	e := setup(t)
	text := "schema_version: 2\nvirtual_routers: [{name: VR-01}]\ngateways:\n  - {uuid: cf61d42d-5d44-4c47-9bd8-63845817669d, name: gw1}\n"
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		switch r.Op {
		case control.OpShow:
			return &control.Response{OK: true, Text: text, Gateway: "cf61d42d-5d44-4c47-9bd8-63845817669d", GatewayName: "gw1"}, nil
		case control.OpLoad:
			text = r.Text
			return &control.Response{OK: true}, nil
		case control.OpOverview:
			return &control.Response{OK: true, Overview: &control.Overview{Hostname: "gw1"}}, nil
		case control.OpSystem:
			return &control.Response{OK: true, System: &control.SystemNow{Hostname: "gw1", Domain: "lab.test", Device: "enX0"}}, nil
		}
		return &control.Response{OK: true}, nil
	}
	e.s.mu.Lock()
	e.s.sessions = map[string]*session{"tok": {name: "alice", role: accounts.RoleAdmin, created: e.now, seen: e.now}}
	e.s.mu.Unlock()

	code, out := e.call(webUID, "GET", "/api/v1/system", "tok", nil)
	cfg := out["configured"].(map[string]any)
	if code != 200 || cfg["domain"] != "" || cfg["no_domain"] != false {
		t.Fatalf("%d %v", code, out)
	}
	if now := out["now"].(map[string]any); now["domain"] != "lab.test" {
		t.Fatalf("now: %v", now)
	}

	if code, out = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "names", "hostname": "vpn1", "domain": " Example.NET "}); code != 200 || out["saved"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if !strings.Contains(text, "domain: example.net\n") || strings.Contains(text, "no_domain") {
		t.Fatalf("the candidate:\n%s", text)
	}
	// Without the keys, the domain stays.
	if code, _ = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "names", "hostname": "vpn2"}); code != 200 || !strings.Contains(text, "domain: example.net\n") || !strings.Contains(text, "hostname: vpn2") {
		t.Fatalf("a request without the domain removed it:\n%s", text)
	}
	code, out = e.call(webUID, "GET", "/api/v1/system", "tok", nil)
	if cfg = out["configured"].(map[string]any); code != 200 || cfg["domain"] != "example.net" {
		t.Fatalf("%d %v", code, out)
	}
	// Other parts do not touch it.
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "time", "no_time_servers": true})
	if !strings.Contains(text, "domain: example.net\n") {
		t.Fatalf("the time servers took the domain:\n%s", text)
	}

	// No domain: the domain goes.
	if code, _ = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "names", "hostname": "vpn2", "no_domain": true}); code != 200 {
		t.Fatalf("%d", code)
	}
	if !strings.Contains(text, "no_domain: true") || strings.Contains(text, "example.net") {
		t.Fatalf("no domain:\n%s", text)
	}
	// An empty domain: as the system has it, which is nothing in the file.
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "names", "domain": ""})
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "time"})
	if strings.Contains(text, "management:") {
		t.Fatalf("the default is written:\n%s", text)
	}
}
