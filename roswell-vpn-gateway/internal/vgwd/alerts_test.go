// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/alerts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/engine"
	"roswell-vpn-gateway/internal/watch"
)

func states(a []alerts.Alert) string {
	var out []string
	for _, x := range a {
		out = append(out, x.Object+" "+x.State)
	}
	return strings.Join(out, ", ")
}

// A monitored VPN Connection is down when it has no IKE SA, or no CHILD
// SA installed (D375). It counts as down after DownAfter, and not in the
// first minutes after vgwd starts, while the tunnels come up. One that is
// not monitored, disabled, a Failover tunnel on standby or without an end
// on this member says nothing.
func TestMonitoredVPNAlerts(t *testing.T) {
	start := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)
	run := &config.Config{VPNConnections: []config.VPNConnection{
		{Name: "a", Monitored: true}, {Name: "b", Monitored: true}, {Name: "c", Monitored: true},
		{Name: "d"}, {Name: "e", Monitored: true}, {Name: "f", Monitored: true}}}
	tunnels := []engine.TunnelStatus{{Name: "a", State: engine.StateDown}, {Name: "b", State: engine.StateP1},
		{Name: "c", State: engine.StateUp}, {Name: "d", State: engine.StateDown},
		{Name: "e", State: engine.StateStandby}, {Name: "f", State: engine.StateWaiting}}
	w := newAlertWatch(start)
	got, keep := w.vpnAlerts("gw1", run, tunnels, start.Add(10*time.Second))
	if states(got) != "c up" {
		t.Errorf("at the start: %s", states(got))
	}
	if len(keep) != 5 || keep["d"] {
		t.Errorf("monitored: %v", keep)
	}
	// Still down after the grace: down now.
	now := start.Add(StartGrace)
	if got, _ = w.vpnAlerts("gw1", run, tunnels, now); states(got) != "a down, b down, c up, f down" {
		t.Errorf("after the grace: %s", states(got))
	}
	for _, a := range got {
		switch a.Object {
		case "a":
			if a.Event != config.AlertVPN || a.Gateway != "gw1" || !strings.Contains(a.Text, "VPN Connection a is down on gw1. It has no IKE SA") {
				t.Errorf("%+v", a)
			}
		case "b":
			if !strings.Contains(a.Text, "It has an IKE SA, but no CHILD SA is installed") {
				t.Errorf("%+v", a)
			}
		case "f":
			if !strings.Contains(a.Text, "The host name of its peer has no address") {
				t.Errorf("%+v", a)
			}
		}
	}
	// a comes up: up, with how long it was down. A short drop of c is
	// not yet down.
	tunnels[0].State, tunnels[2].State = engine.StateUp, engine.StateDown
	now = now.Add(2 * time.Minute)
	got, _ = w.vpnAlerts("gw1", run, tunnels, now)
	if states(got) != "a up, b down, f down" {
		t.Errorf("a up: %s", states(got))
	}
	if !strings.Contains(got[0].Text, "VPN Connection a is up again on gw1.") {
		t.Errorf("%+v", got[0])
	}
	if got, _ = w.vpnAlerts("gw1", run, tunnels, now.Add(DownAfter)); !strings.Contains(states(got), "c down") {
		t.Errorf("c after a minute: %s", states(got))
	}
}

// The alert "up" can wait: Raise holds it while the alert "down" of the same
// VPN Connection is less than 5 minutes old, and the next looks raise it
// again. Each of them says how long the VPN Connection was down, from the
// first look that saw it down to the first that saw it up (found in the lab
// test of D375, fixed in D386). A short drop after it, which does not count
// as down, does not take its place.
func TestAnUpThatWaitsSaysHowLongItWasDown(t *testing.T) {
	start := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)
	run := &config.Config{VPNConnections: []config.VPNConnection{{Name: "a", Monitored: true}}}
	down := []engine.TunnelStatus{{Name: "a", State: engine.StateDown}}
	up := []engine.TunnelStatus{{Name: "a", State: engine.StateUp}}
	w := newAlertWatch(start)
	w.vpnAlerts("gw1", run, down, start)
	w.vpnAlerts("gw1", run, down, start.Add(StartGrace))
	back := start.Add(StartGrace + 3*time.Minute)
	want := "It was down for 6 minutes, from " + when(start) + " to " + when(back) + "."
	for _, look := range []time.Duration{0, AlertEvery, 2 * time.Minute, 5 * time.Minute} {
		got, _ := w.vpnAlerts("gw1", run, up, back.Add(look))
		if len(got) != 1 || got[0].State != alerts.StateUp || !strings.Contains(got[0].Text, want) {
			t.Errorf("up, %v after it came back: %+v", look, got)
		}
	}
	// A drop of 30 seconds, then up again: the text still names the outage.
	w.vpnAlerts("gw1", run, down, back.Add(6*time.Minute))
	got, _ := w.vpnAlerts("gw1", run, up, back.Add(6*time.Minute+30*time.Second))
	if len(got) != 1 || !strings.Contains(got[0].Text, want) {
		t.Errorf("after a short drop: %+v", got)
	}
	// A new outage that counts takes its place.
	again := back.Add(10 * time.Minute)
	w.vpnAlerts("gw1", run, down, again)
	w.vpnAlerts("gw1", run, down, again.Add(DownAfter))
	got, _ = w.vpnAlerts("gw1", run, up, again.Add(2*time.Minute))
	if len(got) != 1 || !strings.Contains(got[0].Text, "It was down for 2 minutes, from "+when(again)) {
		t.Errorf("a second outage: %+v", got)
	}
}

// The same for the other member of a cluster.
func TestAMemberThatAnswersAgainSaysForHowLong(t *testing.T) {
	start := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)
	w := newAlertWatch(start)
	down := peerAnswer{clustered: true, name: "gw2", known: true}
	up := down
	up.ok = true
	from := start.Add(StartGrace)
	w.memberAlert("gw1", down, from)
	w.memberAlert("gw1", down, from.Add(DownAfter))
	back := from.Add(4 * time.Minute)
	want := "It did not answer for 4 minutes, from " + when(from) + " to " + when(back) + "."
	for _, look := range []time.Duration{0, AlertEvery, 5 * time.Minute} {
		if a := w.memberAlert("gw1", up, back.Add(look)); a == nil || a.State != alerts.StateUp || !strings.Contains(a.Text, want) {
			t.Errorf("up, %v after it answered again: %+v", look, a)
		}
	}
}

// The other member of a cluster that does not answer for DownAfter is down;
// it answers again: up. Without a cluster nothing is said.
func TestClusterMemberAlerts(t *testing.T) {
	start := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)
	w := newAlertWatch(start)
	now := start.Add(StartGrace)
	if a := w.memberAlert("gw1", peerAnswer{}, now); a != nil {
		t.Errorf("no cluster: %+v", a)
	}
	down := peerAnswer{clustered: true, name: "gw2", known: true, detail: "connection refused"}
	if a := w.memberAlert("gw1", down, now); a != nil {
		t.Errorf("at once: %+v", a)
	}
	a := w.memberAlert("gw1", down, now.Add(DownAfter))
	if a == nil || a.State != alerts.StateDown || a.Object != "gw2" || !strings.Contains(a.Text, "The cluster member gw2 does not answer gw1") || !strings.Contains(a.Text, "connection refused") {
		t.Fatalf("down: %+v", a)
	}
	up := down
	up.ok = true
	if a := w.memberAlert("gw1", up, now.Add(2*DownAfter)); a == nil || a.State != alerts.StateUp || !strings.Contains(a.Text, "The cluster member gw2 answers gw1 again") {
		t.Errorf("up: %+v", a)
	}
}

// What expires: each member says its own certificates; the shared PKI is
// said by one member only, the first by its UUID, unless the other member
// does not answer.
func TestExpiryAlerts(t *testing.T) {
	now := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)
	list := []control.Expiry{{Kind: "certificate", Name: "gw1", At: now.Add(10 * 24 * time.Hour)},
		{Kind: kindWebCert, At: now.Add(-time.Hour), Expired: true}}
	got := expiryAlerts("gw1", list, true, now)
	if states(got) != "certificate gw1 expires, web certificate of gw1 expired" {
		t.Errorf("%s", states(got))
	}
	if !strings.Contains(got[0].Text, "The certificate gw1 expires on 2027-01-02, in 10 days") || !strings.Contains(got[1].Text, "The web certificate of gw1 expired on 2026-12-23") {
		t.Errorf("%+v", got)
	}
	if got := expiryAlerts("gw1", list, false, now); states(got) != "web certificate of gw1 expired" {
		t.Errorf("not the shared ones: %s", states(got))
	}
}

// Updates that wait: security updates alone unless all are asked for; a
// restart that is necessary is its own event.
func TestUpdateAlerts(t *testing.T) {
	u := &control.Updates{Total: 3, Security: 0, Packages: []string{"tzdata", "vim", "less"}}
	if got := updateAlerts("gw1", u, false); len(got) != 0 {
		t.Errorf("no security update: %s", states(got))
	}
	got := updateAlerts("gw1", u, true)
	if len(got) != 1 || got[0].Event != config.AlertUpdates || !strings.Contains(got[0].Text, "3 updates of the operating system wait on gw1, 0 of them security updates: tzdata, vim, less.") {
		t.Errorf("all: %+v", got)
	}
	u.Security, u.Reboot = 1, true
	got = updateAlerts("gw1", u, false)
	if states(got) != "operating system waiting, gw1 necessary" || !strings.Contains(got[1].Text, "An installed update makes a restart of gw1 necessary") {
		t.Errorf("security and restart: %+v", got)
	}
	if got := updateAlerts("gw1", nil, true); len(got) != 0 {
		t.Error("nothing known, something said")
	}
}

// What the watchdog left for an admin, once each while it lasts.
func TestWatchdogAlerts(t *testing.T) {
	st := watch.Status{Problems: []watch.Problem{{What: "roswell-ike-VR-OUT-0001.service", Text: "restarted 3 times in the last hour", Since: time.Now()}}}
	got, keep := watchdogAlerts("gw1", st)
	if len(got) != 1 || !keep["roswell-ike-VR-OUT-0001.service"] || got[0].State != alerts.StateTask ||
		!strings.Contains(got[0].Text, "The watchdog of gw1 left a task for an admin: roswell-ike-VR-OUT-0001.service: restarted 3 times in the last hour.") {
		t.Errorf("%+v %v", got, keep)
	}
}

// The scheduled update (D374) tells of a failure through alertUpdateFailed;
// one run sends one alert.
func TestUpdateFailedAlert(t *testing.T) {
	a := updateFailedAlert("gw1", "2026-12-23T03:00:00Z", "apt-get ended with exit status 100")
	if a.Event != config.AlertUpdateFailed || a.Object != "2026-12-23T03:00:00Z" || a.State != alerts.StateFailed ||
		!strings.Contains(a.Text, "The scheduled update of gw1 that started at 2026-12-23T03:00:00Z failed: apt-get ended with exit status 100.") {
		t.Errorf("%+v", a)
	}
}
