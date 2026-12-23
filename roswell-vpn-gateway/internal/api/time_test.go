// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
)

// The time servers of a gateway (D372) are a part of its management
// settings of their own: saved by themselves, in the candidate, and shown
// with what chrony does now.
func TestTimeServersAreSavedInTheCandidate(t *testing.T) {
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
			return &control.Response{OK: true, System: &control.SystemNow{Hostname: "gw1", Device: "enX0",
				TimeKnown: true, TimeFollows: "192.0.2.123", TimeSources: 4}}, nil
		}
		return &control.Response{OK: true}, nil
	}
	e.s.mu.Lock()
	e.s.sessions = map[string]*session{"tok": {name: "alice", role: accounts.RoleAdmin, created: e.now, seen: e.now}}
	e.s.mu.Unlock()

	code, out := e.call(webUID, "GET", "/api/v1/system", "tok", nil)
	cfg := out["configured"].(map[string]any)
	if code != 200 || len(cfg["time_servers"].([]any)) != 0 || cfg["no_time_servers"] != false {
		t.Fatalf("%d %v", code, out)
	}
	if now := out["now"].(map[string]any); now["time_follows"] != "192.0.2.123" || now["time_known"] != true {
		t.Fatalf("now: %v", now)
	}

	if code, out = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "time", "time_servers": []string{" NTP1.Example.com ", "", "192.0.2.123"}}); code != 200 || out["saved"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if !strings.Contains(text, "time_servers:\n        - ntp1.example.com\n        - 192.0.2.123\n") || strings.Contains(text, "no_time_servers") {
		t.Fatalf("the candidate:\n%s", text)
	}
	// The host name and DNS servers are saved without a change to them.
	if code, _ = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "names", "hostname": "gw-one"}); code != 200 || !strings.Contains(text, "- ntp1.example.com") {
		t.Fatalf("the names took the time servers:\n%s", text)
	}
	code, out = e.call(webUID, "GET", "/api/v1/system", "tok", nil)
	if cfg = out["configured"].(map[string]any); code != 200 || len(cfg["time_servers"].([]any)) != 2 {
		t.Fatalf("%d %v", code, out)
	}

	// Off: no server is kept with it.
	if code, _ = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "time", "no_time_servers": true, "time_servers": []string{"ntp1.example.com"}}); code != 200 {
		t.Fatalf("%d", code)
	}
	if !strings.Contains(text, "no_time_servers: true") || strings.Contains(text, "ntp1.example.com") {
		t.Fatalf("off:\n%s", text)
	}
	// The default is nothing in the file.
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "names"})
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "time"})
	if strings.Contains(text, "management:") {
		t.Fatalf("the default is written:\n%s", text)
	}
}
