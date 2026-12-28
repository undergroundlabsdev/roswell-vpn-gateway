// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
)

// The time zone of a gateway (D389) is saved with its time settings, in the
// candidate, and shown with the zone that the system has now and the zones
// that it knows.
func TestTimeZoneIsSavedInTheCandidate(t *testing.T) {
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
			return &control.Response{OK: true, System: &control.SystemNow{Hostname: "gw1", Device: "enX0", TimeZone: "America/New_York", TimeZones: []string{"UTC", "America/New_York", "Europe/Berlin"}}}, nil
		}
		return &control.Response{OK: true}, nil
	}
	e.s.mu.Lock()
	e.s.sessions = map[string]*session{"tok": {name: "alice", role: accounts.RoleAdmin, created: e.now, seen: e.now}}
	e.s.mu.Unlock()

	code, out := e.call(webUID, "GET", "/api/v1/system", "tok", nil)
	if cfg := out["configured"].(map[string]any); code != 200 || cfg["time_zone"] != "" {
		t.Fatalf("%d %v", code, out)
	}
	// The zone that the system has is with what the system has now; the
	// zones that it knows are the page's list, beside it.
	if now := out["now"].(map[string]any); now["time_zone"] != "America/New_York" || now["time_zones"] != nil {
		t.Fatalf("now: %v", now)
	}
	if zones, _ := out["time_zones"].([]any); len(zones) != 3 || zones[2] != "Europe/Berlin" {
		t.Fatalf("the zones: %v", out["time_zones"])
	}
	if code, out = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "time", "time_zone": " Europe/Berlin "}); code != 200 || out["saved"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if !strings.Contains(text, "time_zone: Europe/Berlin") {
		t.Fatalf("the candidate has no time zone:\n%s", text)
	}
	// A save of the time servers that says nothing of the zone, as a client
	// of an earlier release sends it, keeps the zone.
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "time", "no_time_servers": true})
	if !strings.Contains(text, "time_zone: Europe/Berlin") || !strings.Contains(text, "no_time_servers: true") {
		t.Fatalf("a save of the time servers removed the time zone:\n%s", text)
	}
	// An empty zone removes the setting: the system's zone then stays.
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "time", "no_time_servers": true, "time_zone": ""})
	if strings.Contains(text, "time_zone") {
		t.Fatalf("an empty time zone did not remove the setting:\n%s", text)
	}
}
