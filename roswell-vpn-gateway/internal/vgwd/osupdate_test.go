// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/engine"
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
	// unknown: systemctl gives no clear answer.
	unknown bool
	// held: schedule() waits until hold is closed, and says so on held.
	hold, held chan struct{}
}

func (m *updMachine) stateDir() string     { return m.dir }
func (m *updMachine) boot() string         { return m.bootID }
func (m *updMachine) active() (bool, bool) { return m.running && !m.unknown, !m.unknown }
func (m *updMachine) start() error {
	m.starts++
	if m.startErr == nil {
		m.running = true
	}
	return m.startErr
}
func (m *updMachine) upTunnels() []string { return m.up }
func (m *updMachine) schedule() *config.UpdateSchedule {
	if m.hold != nil {
		m.held <- struct{}{}
		<-m.hold
	}
	return m.sched
}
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

// D386: after an update the member is back when the VPN Connections that it
// brings up by itself are up again. A Failover VPN Connection is on the
// member that holds the cluster addresses: after a restart that is the other
// member (with no Preferred Member it keeps them), and here it is "standby".
// A VPN Connection that starts on demand stays down until traffic goes
// through it. The run does not wait for either.
func TestOnlyTunnelsOfThisMemberCountForBack(t *testing.T) {
	c := &config.Config{
		ClusterAddresses: &config.ClusterAddresses{Interfaces: []config.ClusterInterface{{Label: "OUT-0001", Addresses: []string{"172.30.104.10/24"}}}},
		VPNConnections: []config.VPNConnection{
			{Name: "own", OutsideInterface: "OUT-0001", LocalAddress: "172.30.104.11"},
			{Name: "failover", OutsideInterface: "OUT-0001", LocalAddress: "172.30.104.10"},
			{Name: "on-demand", OutsideInterface: "OUT-0001", LocalAddress: "172.30.104.11", Negotiation: "on_demand"},
			{Name: "waits", OutsideInterface: "OUT-0001", LocalAddress: "172.30.104.11", Negotiation: "wait"},
			{Name: "down", OutsideInterface: "OUT-0001", LocalAddress: "172.30.104.11"},
		}}
	ts := []engine.TunnelStatus{{Name: "own", State: engine.StateUp}, {Name: "failover", State: engine.StateUp},
		{Name: "on-demand", State: engine.StateUp}, {Name: "waits", State: engine.StateUp}, {Name: "down", State: engine.StateDown}}
	if got := countedTunnels(c, ts); !slices.Equal(got, []string{"own", "waits"}) {
		t.Fatalf("counted: %q", got)
	}
}

// D386: the cluster hello reads what the schedule waits for at every visit
// (updatesMember). A look at the schedule that waits for vgwd's lock or for
// the IKE daemon must not hold the hello past the cluster's time limit.
func TestTheNoteDoesNotWaitForALook(t *testing.T) {
	m := &updMachine{dir: t.TempDir(), bootID: "b1", hold: make(chan struct{}), held: make(chan struct{}, 1)}
	var u osUpdates
	done := make(chan struct{})
	go func() { u.tick(m, time.Now()); close(done) }()
	<-m.held
	got := make(chan string, 1)
	go func() { got <- u.note() }()
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Error("the note waits for the look at the schedule")
	}
	close(m.hold)
	<-done
}

// D386: when systemctl gives no clear answer, a run that runs is not marked
// as failed; a restart of the gateway is still seen.
func TestAnUnclearServiceStateFailsNoRun(t *testing.T) {
	now := time.Date(2026, 12, 23, 14, 0, 0, 0, time.Local)
	m := &updMachine{dir: t.TempDir(), bootID: "b1", unknown: true}
	if err := osupdate.SaveRun(m.dir, &osupdate.Run{ID: 1, Trigger: osupdate.TriggerManual, Phase: osupdate.PhaseRunning, Asked: now.Add(-10 * time.Minute).Unix(), Start: now.Add(-10 * time.Minute).Unix()}); err != nil {
		t.Fatal(err)
	}
	var u osUpdates
	u.tick(m, now)
	if r := m.run(t); r.Phase != osupdate.PhaseRunning {
		t.Fatalf("not known, marked: %+v", r)
	}
	m.unknown = false
	u.tick(m, now.Add(time.Minute))
	if r := m.run(t); r.Phase != osupdate.PhaseFailed {
		t.Fatalf("stopped, not marked: %+v", r)
	}
	// A restart: another boot, whatever systemctl says.
	m2 := &updMachine{dir: t.TempDir(), bootID: "b2", unknown: true}
	if err := osupdate.SaveRun(m2.dir, &osupdate.Run{ID: 2, Trigger: osupdate.TriggerSchedule, Phase: osupdate.PhaseRestarting, Boot: "b1", End: now.Unix()}); err != nil {
		t.Fatal(err)
	}
	u.tick(m2, now.Add(time.Minute))
	if r := m2.run(t); r.Phase != osupdate.PhaseDone || r.Restarted == 0 {
		t.Fatalf("after the restart: %+v", r)
	}
}

// D386 (D374): the button is refused while this member is not back with
// its tunnels up after its own update.
func TestTheButtonWaitsForTheTunnelsHere(t *testing.T) {
	now := time.Date(2026, 12, 23, 14, 0, 0, 0, time.Local)
	m := &updMachine{dir: t.TempDir(), bootID: "b1", up: []string{"site-b"}}
	var u osUpdates
	if _, err := u.install(m, now, "alice"); err != nil {
		t.Fatal(err)
	}
	m.serviceDone(t, now.Add(time.Minute), osupdate.PhaseDone)
	m.up = nil
	u.tick(m, now.Add(2*time.Minute))
	if _, err := u.install(m, now.Add(3*time.Minute), "bob"); err == nil || m.starts != 1 {
		t.Fatalf("started while the tunnels are not up: %v", err)
	}
	m.up = []string{"site-b"}
	u.tick(m, now.Add(4*time.Minute))
	if _, err := u.install(m, now.Add(5*time.Minute), "bob"); err != nil || m.starts != 2 {
		t.Fatalf("back: %v", err)
	}
}

// unwritableOrder makes order.json a directory: it cannot be written, as
// on a full disk.
func unwritableOrder(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, osupdate.Dir, osupdate.OrderFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
}

// D386: when the order cannot be kept (a full disk), a scheduled run or a
// run that follows the other member does not start again after each run.
func TestAnOrderThatCannotBeKeptStartsOnce(t *testing.T) {
	m := &updMachine{dir: t.TempDir(), bootID: "b1", sched: &config.UpdateSchedule{Enabled: true, Schedule: "daily", Time: "03:30"}}
	unwritableOrder(t, m.dir)
	var u osUpdates
	slot := time.Date(2026, 12, 23, 3, 30, 0, 0, time.Local)
	u.tick(m, slot.Add(time.Minute))
	m.serviceDone(t, slot.Add(5*time.Minute), osupdate.PhaseDone)
	u.tick(m, slot.Add(6*time.Minute))
	u.tick(m, slot.Add(7*time.Minute))
	if m.starts != 1 {
		t.Fatalf("the schedule: %d starts", m.starts)
	}

	now := time.Date(2026, 12, 23, 14, 0, 0, 0, time.Local)
	theirs := &osupdate.Run{ID: 99, Trigger: osupdate.TriggerManual, Follow: true, Phase: osupdate.PhaseDone,
		Asked: now.Add(-10 * time.Minute).Unix(), End: now.Add(-time.Minute).Unix(), TunnelsUp: now.Unix()}
	f := &updMachine{dir: t.TempDir(), bootID: "b1", clustered: true, other: &osupdate.Peer{Name: "gw1", Seen: now, Knows: true, Run: theirs}}
	unwritableOrder(t, f.dir)
	u.tick(f, now)
	f.serviceDone(t, now.Add(5*time.Minute), osupdate.PhaseDone)
	u.tick(f, now.Add(6*time.Minute))
	u.tick(f, now.Add(7*time.Minute))
	if f.starts != 1 {
		t.Fatalf("the follow: %d starts", f.starts)
	}
}

// D386: a scheduled run that could not be recorded did not start: the set
// time is not used up, and the next look starts it.
func TestARunThatCouldNotBeRecordedStartsLater(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a directory without write permission")
	}
	m := &updMachine{dir: t.TempDir(), bootID: "b1", sched: &config.UpdateSchedule{Enabled: true, Schedule: "daily", Time: "03:30"}}
	d := filepath.Join(m.dir, osupdate.Dir)
	if err := os.MkdirAll(d, 0o500); err != nil {
		t.Fatal(err)
	}
	var u osUpdates
	slot := time.Date(2026, 12, 23, 3, 30, 0, 0, time.Local)
	u.tick(m, slot.Add(time.Minute))
	if m.starts != 0 {
		t.Fatal("started without a record")
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	u.tick(m, slot.Add(2*time.Minute))
	if r := m.run(t); m.starts != 1 || r.Slot != slot.Unix() {
		t.Fatalf("%d %+v", m.starts, r)
	}
}
