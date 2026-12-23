// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http/httptest"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/bgpopt"
)

// A duplex that is said and is not full is the one shown in red (D247).
func TestSpeedAndDuplexShown(t *testing.T) {
	for _, c := range []struct {
		speed            int
		duplex           string
		text, duplexText string
		bad              bool
	}{
		{10000, "full", "10 Gbit/s", "Full", false},
		{2500, "full", "2.5 Gbit/s", "Full", false},
		{100, "half", "100 Mbit/s", "Half", true},
		{0, "unknown", "", "Unknown", true},
		{0, "", "", "", false}, // a virtual card: nothing said, nothing red
	} {
		p := port{Speed: c.speed, Duplex: c.duplex}
		if p.SpeedText() != c.text || p.DuplexText() != c.duplexText || p.DuplexBad() != c.bad {
			t.Errorf("%+v: %q %q %v", c, p.SpeedText(), p.DuplexText(), p.DuplexBad())
		}
	}
}

// Settings marked hidden are not on the pages, and a save leaves the value
// a configuration has for one as it is (D258).
func TestHiddenSettingsAreNotOffered(t *testing.T) {
	for _, scope := range []bgpopt.Scope{bgpopt.ScopePeer, bgpopt.ScopeInstance} {
		tabs := map[string]bool{}
		for _, o := range bgpopt.Options(scope) {
			tabs[o.Tab] = true
		}
		for tab := range tabs {
			page := string(optFields(string(scope), tab, bgpopt.Set{"shutdown_rtt": 200, "shutdown_message": "back at two"}, "", "", &netData{}, "VR-01"))
			for _, gone := range []string{"shutdown_message", "shutdown_rtt", "Shutdown Message", "Shutdown on RTT", "RTT Keepalive Count", `name="solo"`} {
				if strings.Contains(page, gone) {
					t.Errorf("%s, tab %s: %q is on the page", scope, tab, gone)
				}
			}
		}
	}
	r := httptest.NewRequest("POST", "/", strings.NewReader("description=x"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	got := optRead(r, bgpopt.ScopePeer, "", bgpopt.Set{"shutdown_rtt": 200, "shutdown_message": "back at two"})
	if got["shutdown_rtt"] != 200 || got["shutdown_message"] != "back at two" {
		t.Errorf("a save lost the hidden settings: %v", got)
	}
}

// A field that takes numbers says which ones (D259).
func TestNumberFieldsSayTheirRange(t *testing.T) {
	page := string(optFields("route-map", "set", bgpopt.Set{}, "o.", "", &netData{}, ""))
	for _, want := range []string{
		"The number of times that the AS of the neighbor is added again at the start of the path. Range: 1 to 10.",
		`<p class="hint">Range: 1 to 255.</p>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the Set tab lacks %q", want)
		}
	}
	if n := strings.Count(page, "Range:"); n < 5 {
		t.Errorf("only %d fields of the Set tab say their range", n)
	}
}
