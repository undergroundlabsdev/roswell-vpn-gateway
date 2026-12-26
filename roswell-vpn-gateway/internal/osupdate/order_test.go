// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package osupdate

import (
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
)

func at(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.ParseInLocation("2006-01-02 15:04", s, time.Local)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// The set time that a scheduled update is for: the latest one that is
// not after now, daily or on a day of the week (D374).
func TestSlot(t *testing.T) {
	daily := &config.UpdateSchedule{Enabled: true, Schedule: "daily", Time: "03:30"}
	weekly := &config.UpdateSchedule{Enabled: true, Schedule: "weekly", Weekday: "sunday", Time: "03:30"}
	for _, c := range []struct {
		u        *config.UpdateSchedule
		now, out string
	}{
		{daily, "2026-12-23 03:29", "2026-12-22 03:30"},
		{daily, "2026-12-23 03:30", "2026-12-23 03:30"},
		{daily, "2026-12-23 23:00", "2026-12-23 03:30"},
		{weekly, "2026-12-27 03:30", "2026-12-27 03:30"}, // a Sunday
		{weekly, "2026-12-27 03:29", "2026-12-20 03:30"},
		{weekly, "2026-12-23 12:00", "2026-12-20 03:30"},
	} {
		s, ok := Slot(c.u, at(t, c.now))
		if !ok || !s.Equal(at(t, c.out)) {
			t.Errorf("%s %s at %s: %v %v, want %s", c.u.Schedule, c.u.Time, c.now, s, ok, c.out)
		}
	}
	if _, ok := Slot(&config.UpdateSchedule{Schedule: "weekly", Weekday: "someday", Time: "03:30"}, time.Now()); ok {
		t.Error("a day that is not one")
	}
}

// A gateway by itself installs at the set time, in the update window
// only, and once for each set time.
func TestScheduledAlone(t *testing.T) {
	u := &config.UpdateSchedule{Enabled: true, Schedule: "daily", Time: "03:30"}
	slot := at(t, "2026-12-23 03:30").Unix()
	in := Input{Schedule: u}
	for _, c := range []struct {
		now   string
		order Order
		own   *Run
		want  string // start, wait, skip or ""
	}{
		{"2026-12-23 03:29", Order{Slot: at(t, "2026-12-22 03:30").Unix()}, nil, ""},
		{"2026-12-23 03:30", Order{}, nil, "start"},
		{"2026-12-23 07:29", Order{}, nil, "start"},
		{"2026-12-23 07:30", Order{}, nil, ""}, // after the window: not now
		{"2026-12-23 03:31", Order{Slot: slot}, nil, ""},
		{"2026-12-23 03:31", Order{}, &Run{Phase: PhaseRunning}, "wait"},
	} {
		in.Now, in.Order, in.Own = at(t, c.now), c.order, c.own
		if got := Scheduled(in); got.Action != c.want {
			t.Errorf("%s %+v: %+v, want %q", c.now, c.order, got, c.want)
		}
	}
	in.Schedule = &config.UpdateSchedule{Schedule: "daily", Time: "03:30"}
	in.Now, in.Order, in.Own = at(t, "2026-12-23 03:30"), Order{}, nil
	if got := Scheduled(in); got.Action != "" {
		t.Errorf("off: %+v", got)
	}
}

// In a cluster the members take the updates one after the other (D374):
// the first at the set time, the second when the first is back and its
// tunnels are up. The second waits two hours at most, and does not
// install after a failure of the first.
func TestScheduledInACluster(t *testing.T) {
	u := &config.UpdateSchedule{Enabled: true, Schedule: "daily", Time: "03:30"}
	slot := at(t, "2026-12-23 03:30")
	now := slot.Add(10 * time.Minute)
	peer := func(r *Run) *Peer {
		return &Peer{Name: "gw1", Seen: now.Add(-10 * time.Second), Knows: true, Run: r}
	}
	sched := func(phase string, up bool) *Run {
		r := &Run{ID: 7, Trigger: TriggerSchedule, Slot: slot.Unix(), Phase: phase, Asked: slot.Unix(), End: now.Add(-time.Minute).Unix()}
		if up {
			r.TunnelsUp = now.Unix()
		}
		return r
	}
	for _, c := range []struct {
		name  string
		first bool
		peer  *Peer
		now   time.Time
		want  string
		note  string
	}{
		{"the first starts", true, peer(nil), now, "start", ""},
		{"the first waits while the other installs", true, peer(&Run{ID: 3, Trigger: TriggerManual, Phase: PhaseRunning, Asked: now.Unix()}), now, "wait", "gw1 installs updates now"},
		{"the second waits for the first", false, peer(nil), now, "wait", "waits for gw1"},
		{"the second waits while the first installs", false, peer(sched(PhaseRunning, false)), now, "wait", "waits for gw1"},
		{"the second waits for the tunnels of the first", false, peer(sched(PhaseDone, false)), now, "wait", "waits for gw1"},
		{"the second starts when the first is back", false, peer(sched(PhaseDone, true)), now, "start", "after gw1"},
		{"a failure of the first", false, peer(sched(PhaseFailed, false)), now, "skip", "The update of gw1 failed"},
		{"two hours without word", false, peer(sched(PhaseDone, false)), slot.Add(2 * time.Hour), "skip", "did not say in 2 hours"},
		{"the first was away", false, &Peer{Name: "gw1"}, slot.Add(2 * time.Hour), "skip", "did not say in 2 hours"},
		{"the run of another set time", false, peer(&Run{ID: 7, Trigger: TriggerSchedule, Slot: slot.Add(-24 * time.Hour).Unix(), Phase: PhaseDone, TunnelsUp: 1}), now, "wait", "waits for gw1"},
		// A member of a release without scheduled updates says nothing of
		// them: the one that does installs by itself.
		{"the other member does not know", false, &Peer{Name: "gw1", Seen: now.Add(-10 * time.Second)}, now, "start", ""},
		// D386: the set time is in each member's own time zone. The run of
		// the first member for the same set time counts when its time zone
		// is another one.
		{"the first, 3 hours east, is back", false, peer(&Run{ID: 7, Trigger: TriggerSchedule, Slot: slot.Add(-3 * time.Hour).Unix(), Phase: PhaseDone, End: slot.Add(-150 * time.Minute).Unix(), TunnelsUp: 1}), now, "start", "after gw1"},
		{"the first, 1 hour west, is back", false, &Peer{Name: "gw1", Seen: slot.Add(100 * time.Minute), Knows: true,
			Run: &Run{ID: 7, Trigger: TriggerSchedule, Slot: slot.Add(time.Hour).Unix(), Phase: PhaseDone, End: slot.Add(90 * time.Minute).Unix(), TunnelsUp: 1}}, slot.Add(100 * time.Minute), "start", "after gw1"},
		{"the first, 1 hour west, installs", false, &Peer{Name: "gw1", Seen: slot.Add(70 * time.Minute), Knows: true,
			Run: &Run{ID: 7, Trigger: TriggerSchedule, Slot: slot.Add(time.Hour).Unix(), Phase: PhaseRunning}}, slot.Add(70 * time.Minute), "wait", "waits for gw1"},
		{"the first, 1 hour west, failed", false, &Peer{Name: "gw1", Seen: slot.Add(70 * time.Minute), Knows: true,
			Run: &Run{ID: 7, Trigger: TriggerSchedule, Slot: slot.Add(time.Hour).Unix(), Phase: PhaseFailed}}, slot.Add(70 * time.Minute), "skip", "The update of gw1 failed"},
	} {
		in := Input{Now: c.now, Schedule: u, Clustered: true, First: c.first, Peer: c.peer}
		got := Scheduled(in)
		if got.Action != c.want || !strings.Contains(got.Note, c.note) || got.Slot != slot.Unix() {
			t.Errorf("%s: %+v, want %q with %q", c.name, got, c.want, c.note)
		}
		if got.Action == "start" && !c.first && c.peer.Knows && got.After != "gw1" {
			t.Errorf("%s: after %q", c.name, got.After)
		}
	}
}

// The button in a cluster: this member first, then the other member when
// this one is back and its tunnels are up. A member follows each run of
// the other once, and not a run of its own that followed (no ping-pong).
func TestFollow(t *testing.T) {
	now := at(t, "2026-12-23 14:00")
	manual := func(phase string, up bool, follow bool) *Run {
		r := &Run{ID: 42, Trigger: TriggerManual, Follow: follow, Phase: phase, Asked: now.Add(-20 * time.Minute).Unix(), End: now.Add(-5 * time.Minute).Unix()}
		if up {
			r.TunnelsUp = now.Add(-time.Minute).Unix()
		}
		return r
	}
	seen := now.Add(-5 * time.Second)
	for _, c := range []struct {
		name  string
		peer  *Peer
		order Order
		own   *Run
		now   time.Time
		want  string
		note  string
	}{
		{"nothing to follow", &Peer{Name: "gw1", Seen: seen, Knows: true}, Order{}, nil, now, "", ""},
		{"not to be followed", &Peer{Name: "gw1", Seen: seen, Knows: true, Run: manual(PhaseDone, true, false)}, Order{}, nil, now, "", ""},
		{"still running", &Peer{Name: "gw1", Seen: seen, Knows: true, Run: manual(PhaseRunning, false, true)}, Order{}, nil, now, "wait", "waits for gw1"},
		{"back", &Peer{Name: "gw1", Seen: seen, Knows: true, Run: manual(PhaseDone, true, true)}, Order{}, nil, now, "start", "after gw1"},
		{"followed already", &Peer{Name: "gw1", Seen: seen, Knows: true, Run: manual(PhaseDone, true, true)}, Order{Followed: 42}, nil, now, "", ""},
		{"failed there", &Peer{Name: "gw1", Seen: seen, Knows: true, Run: manual(PhaseFailed, false, true)}, Order{}, nil, now, "skip", "The update of gw1 failed"},
		{"too late", &Peer{Name: "gw1", Seen: seen, Knows: true, Run: manual(PhaseDone, false, true)}, Order{}, nil, now.Add(2 * time.Hour), "skip", "did not say in 2 hours"},
		{"an update runs here", &Peer{Name: "gw1", Seen: seen, Knows: true, Run: manual(PhaseDone, true, true)}, Order{}, &Run{Phase: PhaseRunning}, now, "wait", ""},
	} {
		got := Follow(c.now, c.peer, c.order, c.own)
		if got.Action != c.want || !strings.Contains(got.Note, c.note) {
			t.Errorf("%s: %+v, want %q with %q", c.name, got, c.want, c.note)
		}
		if got.Action == "start" && (got.After != "gw1" || got.Followed != 42) {
			t.Errorf("%s: %+v", c.name, got)
		}
		if got.Action == "skip" && got.Followed != 42 {
			t.Errorf("%s: the decision is not kept: %+v", c.name, got)
		}
	}
	// A run of long ago (the members were apart) is not followed, and
	// nothing is said about it.
	old := manual(PhaseDone, true, true)
	old.Asked = now.Add(-72 * time.Hour).Unix()
	if got := Follow(now, &Peer{Name: "gw1", Seen: seen, Knows: true, Run: old}, Order{}, nil); got.Action != "skip" || got.Note != "" || got.Followed != 42 {
		t.Errorf("a run of long ago: %+v", got)
	}
}

// The button is refused while either member installs updates, so that
// one member is always there.
func TestOneMemberAtATime(t *testing.T) {
	now := at(t, "2026-12-23 14:00")
	if err := CanStart(now, &Run{Phase: PhaseRunning}, nil); err == nil || !strings.Contains(err.Error(), "installs updates now") {
		t.Errorf("own: %v", err)
	}
	busy := &Peer{Name: "gw1", Seen: now.Add(-10 * time.Second), Knows: true, Run: &Run{Phase: PhaseDone, End: now.Add(-time.Minute).Unix()}}
	if err := CanStart(now, nil, busy); err == nil || !strings.Contains(err.Error(), "gw1") {
		t.Errorf("the other member is not back: %v", err)
	}
	busy.Run.TunnelsUp = now.Unix()
	if err := CanStart(now, nil, busy); err != nil {
		t.Errorf("the other member is back: %v", err)
	}
	// What a member that does not answer said long ago is not believed.
	gone := &Peer{Name: "gw1", Seen: now.Add(-time.Hour), Knows: true, Run: &Run{Phase: PhaseRunning}}
	if err := CanStart(now, &Run{Phase: PhaseDone, TunnelsUp: now.Unix()}, gone); err != nil {
		t.Errorf("a member away: %v", err)
	}
	// D386 (D374): nor while this member is not back with its tunnels up.
	if err := CanStart(now, &Run{Phase: PhaseDone, End: now.Add(-time.Minute).Unix()}, nil); err == nil || !strings.Contains(err.Error(), "tunnels") {
		t.Errorf("own tunnels not up: %v", err)
	}
	for _, r := range []*Run{{Phase: PhaseDone, TunnelsUp: now.Unix()}, {Phase: PhaseDone, GaveUp: true}, {Phase: PhaseFailed}} {
		if err := CanStart(now, r, nil); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
}

// After the update, the member is back when the VPN Connections that were
// up before are up again. It looks for two hours at most.
func TestTunnelsBack(t *testing.T) {
	end := at(t, "2026-12-23 14:00")
	r := &Run{Phase: PhaseDone, End: end.Unix(), Before: []string{"site-b", "cp-r8220"}}
	if !r.TunnelsBack(end.Add(time.Minute), map[string]bool{"site-b": true}) || r.TunnelsUp != 0 || strings.Join(r.Down, ",") != "cp-r8220" {
		t.Fatalf("one down: %+v", r)
	}
	if !r.TunnelsBack(end.Add(2*time.Minute), map[string]bool{"site-b": true, "cp-r8220": true}) || r.TunnelsUp == 0 || len(r.Down) != 0 || !r.Back() {
		t.Fatalf("all up: %+v", r)
	}
	if r.TunnelsBack(end.Add(3*time.Minute), map[string]bool{}) {
		t.Fatal("a member that is back stays back")
	}
	// None up before: back at once.
	n := &Run{Phase: PhaseDone, End: end.Unix()}
	if !n.TunnelsBack(end, nil) || !n.Back() {
		t.Fatalf("none before: %+v", n)
	}
	// A failed update is never back.
	f := &Run{Phase: PhaseFailed, End: end.Unix()}
	if f.TunnelsBack(end, nil) || f.Back() {
		t.Fatal("failed")
	}
	// Two hours: it stops looking.
	g := &Run{Phase: PhaseDone, End: end.Unix(), Before: []string{"site-b"}}
	if !g.TunnelsBack(end.Add(2*time.Hour), nil) || !g.GaveUp || g.Back() {
		t.Fatalf("two hours: %+v", g)
	}
}
