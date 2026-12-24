// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/osupdate"
)

// updMachine stands in for the gateway: the update service, the tunnels,
// the schedule and the other member.
type updMachine struct {
	dir       string
	bootID    string
	running   bool
	starts    int
	startErr  error
	up        []string
	sched     *config.UpdateSchedule
	clustered bool
	first     bool
	other     *osupdate.Peer
	recounts  int
	alerts    []string
}

func (m *updMachine) stateDir() string { return m.dir }
func (m *updMachine) boot() string     { return m.bootID }
func (m *updMachine) active() bool     { return m.running }
func (m *updMachine) start() error {
	m.starts++
	if m.startErr == nil {
		m.running = true
	}
	return m.startErr
}
func (m *updMachine) upTunnels() []string                { return m.up }
func (m *updMachine) schedule() *config.UpdateSchedule   { return m.sched }
func (m *updMachine) peer() (*osupdate.Peer, bool, bool) { return m.other, m.clustered, m.first }
func (m *updMachine) recount()                           { m.recounts++ }
func (m *updMachine) failed(run, why string)             { m.alerts = append(m.alerts, run+": "+why) }
func (m *updMachine) run(t *testing.T) *osupdate.Run {
	t.Helper()
	r, err := osupdate.LoadRun(m.dir)
	if err != nil || r == nil {
		t.Fatalf("no run: %v", err)
	}
	return r
}

// serviceDone plays the service: the run is done.
func (m *updMachine) serviceDone(t *testing.T, now time.Time, phase string) {
	t.Helper()
	r := m.run(t)
	r.Phase, r.Start, r.End, r.Boot = phase, now.Unix(), now.Unix(), m.bootID
	if err := osupdate.SaveRun(m.dir, r); err != nil {
		t.Fatal(err)
	}
	m.running = false
}

// The schedule starts the service once for each set time, with what it is
// to install, and vgwd follows the run to its end and the tunnels back.
func TestTheScheduleStartsTheService(t *testing.T) {
	m := &updMachine{dir: t.TempDir(), bootID: "b1", up: []string{"site-b"},
		sched: &config.UpdateSchedule{Enabled: true, Schedule: "daily", Time: "03:30", Restart: "when-necessary"}}
	var u osUpdates
	slot := time.Date(2026, 12, 23, 3, 30, 0, 0, time.Local)
	u.tick(m, slot.Add(-time.Minute))
	if m.starts != 0 {
		t.Fatal("started before the set time")
	}
	u.tick(m, slot.Add(time.Minute))
	r := m.run(t)
	if m.starts != 1 || r.Phase != osupdate.PhaseStarted || r.Trigger != osupdate.TriggerSchedule || r.Kind != osupdate.KindSecurity ||
		!r.Restart || r.WindowEnd != slot.Add(osupdate.Window).Unix() || r.Slot != slot.Unix() || !slices.Equal(r.Before, []string{"site-b"}) {
		t.Fatalf("%d %+v", m.starts, r)
	}
	u.tick(m, slot.Add(2*time.Minute))
	if m.starts != 1 {
		t.Fatal("started two times")
	}
	m.serviceDone(t, slot.Add(10*time.Minute), osupdate.PhaseDone)
	m.up = nil
	u.tick(m, slot.Add(11*time.Minute))
	if r = m.run(t); r.TunnelsUp != 0 || !slices.Equal(r.Down, []string{"site-b"}) || m.recounts != 1 {
		t.Fatalf("a tunnel down: %+v, %d recounts", r, m.recounts)
	}
	m.up = []string{"site-b"}
	u.tick(m, slot.Add(12*time.Minute))
	if r = m.run(t); !r.Back() {
		t.Fatalf("not back: %+v", r)
	}
	if u.tick(m, slot.Add(25*time.Hour)); m.starts != 2 {
		t.Fatal("not the next day")
	}
}

// A service that does not start: the run failed, and says why.
func TestAServiceThatDoesNotStart(t *testing.T) {
	m := &updMachine{dir: t.TempDir(), bootID: "b1", startErr: errors.New("Unit roswell-update.service not found.")}
	var u osUpdates
	if _, err := u.install(m, time.Now(), "alice"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("%v", err)
	}
	if r := m.run(t); r.Phase != osupdate.PhaseFailed || !strings.Contains(r.Error, "not found") {
		t.Fatalf("%+v", r)
	}
}

// The button: all waiting updates, this member first; in a cluster the
// other member follows when this one is back. Refused while either member
// installs.
func TestTheButtonInACluster(t *testing.T) {
	now := time.Date(2026, 12, 23, 14, 0, 0, 0, time.Local)
	m := &updMachine{dir: t.TempDir(), bootID: "b1", clustered: true,
		other: &osupdate.Peer{Name: "gw2", Seen: now, Knows: true}}
	var u osUpdates
	r, err := u.install(m, now, "alice")
	if err != nil || r.Kind != osupdate.KindAll || !r.Follow || r.By != "alice" || r.Trigger != osupdate.TriggerManual {
		t.Fatalf("%v %+v", err, r)
	}
	if _, err := u.install(m, now, "bob"); err == nil || m.starts != 1 {
		t.Fatalf("a second run while one runs: %v", err)
	}
	// Alone, nobody follows.
	m2 := &updMachine{dir: t.TempDir(), bootID: "b1"}
	if r, err := u.install(m2, now, "alice"); err != nil || r.Follow {
		t.Fatalf("alone: %v %+v", err, r)
	}
	// The other member installs: refused.
	m3 := &updMachine{dir: t.TempDir(), bootID: "b1", clustered: true,
		other: &osupdate.Peer{Name: "gw2", Seen: now, Knows: true, Run: &osupdate.Run{Phase: osupdate.PhaseRunning}}}
	if _, err := u.install(m3, now, "alice"); err == nil || !strings.Contains(err.Error(), "gw2") || m3.starts != 0 {
		t.Fatalf("the other member installs: %v", err)
	}
}

// The other member's run that is to be followed starts a run here when it
// is back, once.
func TestTheSecondMemberFollows(t *testing.T) {
	now := time.Date(2026, 12, 23, 14, 0, 0, 0, time.Local)
	theirs := &osupdate.Run{ID: 99, Trigger: osupdate.TriggerManual, Follow: true, Phase: osupdate.PhaseRunning, Asked: now.Add(-10 * time.Minute).Unix()}
	m := &updMachine{dir: t.TempDir(), bootID: "b1", clustered: true, other: &osupdate.Peer{Name: "gw1", Seen: now, Knows: true, Run: theirs}}
	var u osUpdates
	u.tick(m, now)
	if m.starts != 0 || !strings.Contains(u.status(m, now).Note, "waits for gw1") {
		t.Fatalf("started before gw1 was back: %+v", u.status(m, now))
	}
	theirs.Phase, theirs.End, theirs.TunnelsUp = osupdate.PhaseDone, now.Unix(), now.Unix()
	u.tick(m, now.Add(time.Minute))
	r := m.run(t)
	if m.starts != 1 || r.Trigger != osupdate.TriggerFollow || r.After != "gw1" || r.Follow || r.Kind != osupdate.KindAll {
		t.Fatalf("%d %+v", m.starts, r)
	}
	m.serviceDone(t, now.Add(5*time.Minute), osupdate.PhaseDone)
	u.tick(m, now.Add(6*time.Minute))
	if m.starts != 1 {
		t.Fatal("followed two times")
	}
	if o := osupdate.LoadOrder(m.dir); o.Followed != 99 {
		t.Fatalf("not kept: %+v", o)
	}
}

// Install, restart and shut down are a superuser's, or root's on the
// gateway itself.
func TestOnlyASuperuserInstallsOrRestarts(t *testing.T) {
	for _, c := range []struct {
		req control.Request
		ok  bool
	}{
		{control.Request{Root: true}, true},
		{control.Request{By: "alice", Role: "superuser"}, true},
		{control.Request{By: "adam", Role: "admin"}, false},
		{control.Request{By: "olga", Role: "operator"}, false},
		{control.Request{}, false},
	} {
		if got := superuserOrRoot(c.req); got != c.ok {
			t.Errorf("%+v: %v", c.req, got)
		}
	}
}

// A scheduled update that failed sends one alert (D375): once for each
// run, named by when it was asked. A failure of the button sends none.
func TestAFailedScheduledUpdateAlertsOnce(t *testing.T) {
	m := &updMachine{dir: t.TempDir(), bootID: "b1", sched: &config.UpdateSchedule{Enabled: true, Schedule: "daily", Time: "03:30"}}
	var u osUpdates
	slot := time.Date(2026, 12, 23, 3, 30, 0, 0, time.Local)
	u.tick(m, slot.Add(time.Minute))
	m.serviceDone(t, slot.Add(5*time.Minute), osupdate.PhaseFailed)
	r := m.run(t)
	r.Error = "apt could not install the updates: E: Sub-process /usr/bin/dpkg returned an error code (1)"
	_ = osupdate.SaveRun(m.dir, r)
	u.tick(m, slot.Add(6*time.Minute))
	u.tick(m, slot.Add(7*time.Minute))
	var again osUpdates // vgwd restarted
	again.tick(m, slot.Add(8*time.Minute))
	want := time.Unix(r.Asked, 0).Format(time.RFC3339) + ": " + r.Error
	if len(m.alerts) != 1 || m.alerts[0] != want {
		t.Fatalf("%q", m.alerts)
	}
	b := &updMachine{dir: t.TempDir(), bootID: "b1"}
	if _, err := u.install(b, slot, "alice"); err != nil {
		t.Fatal(err)
	}
	b.serviceDone(t, slot.Add(time.Minute), osupdate.PhaseFailed)
	u.tick(b, slot.Add(2*time.Minute))
	if len(b.alerts) != 0 {
		t.Fatalf("the button: %q", b.alerts)
	}
}
