// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/alerts"
)

// "vgw alerts status" and "vgw alerts test" (D375): the alerts sent, the
// newest first, each with what each way did; the result of a test.
func TestAlertsText(t *testing.T) {
	at := time.Date(2026, 12, 23, 14, 5, 0, 0, time.UTC)
	recs := []alerts.Record{
		{ID: 2, Alert: alerts.Alert{Event: "vpn", Object: "site-b", State: "down", Time: at, Text: "VPN Connection site-b is down on gw1.\x1b[2J"},
			Results: []alerts.Result{{Channel: "email", Tries: 3, Error: "connection refused"}, {Channel: "webhook", Tries: 1}}},
		{ID: 1, Alert: alerts.Alert{Event: "test", Object: "gw1", State: "test", Time: at.Add(-time.Hour), Text: "This is a test alert."}},
	}
	got := alertsText(recs, time.UTC)
	want := "Alerts that this gateway sent, the newest first:\n" +
		"  2026-12-23 14:05  vpn site-b down: email failed after 3 tries: connection refused; webhook sent\n" +
		"                    VPN Connection site-b is down on gw1.?[2J\n" +
		"  2026-12-23 13:05  test gw1 test: being sent\n" +
		"                    This is a test alert.\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := alertsText(nil, time.UTC); got != "This gateway sent no alert yet.\n" {
		t.Errorf("none: %q", got)
	}
	got = testResultsText([]alerts.Result{{Channel: "email", Tries: 1, Error: "connection refused"}, {Channel: "webhook", Tries: 1}})
	if got != "email:   not sent: connection refused\nwebhook: sent\n" {
		t.Errorf("test: %q", got)
	}
	if !strings.Contains(usage, "vgw alerts status|test") {
		t.Error("the usage text does not name the command")
	}
}
