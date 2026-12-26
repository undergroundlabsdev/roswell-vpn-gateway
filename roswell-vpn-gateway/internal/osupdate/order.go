// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package osupdate

import (
	"errors"
	"time"

	"roswell-vpn-gateway/internal/config"
)

// Slot is the latest set time of the schedule that is not after now.
func Slot(u *config.UpdateSchedule, now time.Time) (time.Time, bool) {
	if u == nil {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("15:04", u.Time, now.Location())
	if err != nil {
		return time.Time{}, false
	}
	s := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, now.Location())
	switch u.Schedule {
	case config.BackupDaily:
		if s.After(now) {
			s = s.AddDate(0, 0, -1)
		}
	case config.BackupWeekly:
		want := -1
		for i, d := range config.Weekdays {
			if d == u.Weekday {
				want = i
			}
		}
		if want < 0 {
			return time.Time{}, false
		}
		s = s.AddDate(0, 0, -((int(s.Weekday()) - want + 7) % 7))
		if s.After(now) {
			s = s.AddDate(0, 0, -7)
		}
	default:
		return time.Time{}, false
	}
	return s, true
}

// sameSetTime reports whether r is the other member's scheduled run of the
// set time slot (Unix seconds) of this member. The schedule is the same on
// both, but each member reads its time in its own time zone (D374), so the
// two set times can be hours apart (D386). Two set times of one member are
// at least 23 hours apart (one day with a change of summer time), so the
// other member's set time that is less than 12 hours from this one is the
// same set time.
func sameSetTime(r *Run, slot int64) bool {
	if r == nil || r.Trigger != TriggerSchedule {
		return false
	}
	d := time.Duration(r.Slot-slot) * time.Second
	return d > -12*time.Hour && d < 12*time.Hour
}

// Peer is the other member of a cluster as this member knows it.
type Peer struct {
	Name string
	// Seen: when it last answered; zero: not since vgwd started.
	Seen time.Time
	// Knows: it tells its updates (a release with D374).
	Knows bool
	// Run: its last run, as it told it.
	Run *Run
}

// fresh reports whether what the other member said is of now.
func (p *Peer) fresh(now time.Time) bool {
	return p != nil && !p.Seen.IsZero() && now.Sub(p.Seen) < Fresh
}

// Input is what the schedule's decision is made from.
type Input struct {
	Now      time.Time
	Schedule *config.UpdateSchedule
	Order    Order
	// Own is this member's last run.
	Own       *Run
	Clustered bool
	// First: in a cluster, this member installs first (the lower UUID).
	First bool
	Peer  *Peer
}

// What a decision says to do.
const (
	Start = "start"
	Wait  = "wait"
	Skip  = "skip"
)

// Decision is what to do now: start a run, wait, or skip (and keep why),
// or nothing ("").
type Decision struct {
	Action string
	Note   string
	// Slot: the set time decided on (Scheduled); Followed: the other
	// member's run decided on (Follow); After: the member followed.
	Slot     int64
	Followed int64
	After    string
}

// Scheduled decides about the schedule: a member by itself installs at the
// set time, in the update window, once. In a cluster the first member
// installs at the set time and the second when the first is back and its
// tunnels are up, at most FollowWait after the set time (D374).
func Scheduled(in Input) Decision {
	if !in.Schedule.On() {
		return Decision{}
	}
	slot, ok := Slot(in.Schedule, in.Now)
	if !ok || !in.Now.Before(slot.Add(Window)) || in.Order.Slot == slot.Unix() {
		return Decision{}
	}
	// D386: the run of this set time is decided also when order.json could
	// not be written (a full disk): no second run after the first ends.
	if in.Own != nil && in.Own.Trigger == TriggerSchedule && in.Own.Slot == slot.Unix() {
		return Decision{}
	}
	d := Decision{Slot: slot.Unix()}
	if in.Own.Active() {
		d.Action, d.Note = Wait, "An update runs now."
		return d
	}
	late := !in.Now.Before(slot.Add(FollowWait))
	if !in.Clustered || in.Peer == nil {
		d.Action = Start
		return d
	}
	p := in.Peer
	if p.fresh(in.Now) && p.Run.busy() && !sameSetTime(p.Run, d.Slot) {
		if late {
			d.Action, d.Note = Skip, p.Name+" installed updates at the set time. This gateway did not install updates."
			return d
		}
		d.Action, d.Note = Wait, p.Name+" installs updates now. This gateway waits."
		return d
	}
	if in.First {
		d.Action = Start
		return d
	}
	// A member of a release without scheduled updates tells nothing of
	// them, and installs none: this member installs by itself.
	if p.fresh(in.Now) && !p.Knows {
		d.Action = Start
		return d
	}
	if r := p.Run; sameSetTime(r, d.Slot) {
		switch {
		case r.Phase == PhaseFailed:
			d.Action, d.Note = Skip, "The update of "+p.Name+" failed. This gateway did not install updates."
			return d
		case r.Back():
			d.Action, d.After, d.Note = Start, p.Name, "Started after "+p.Name+" was back and its tunnels were up."
			return d
		}
	}
	if late {
		d.Action, d.Note = Skip, p.Name+" did not say in 2 hours that it is back after its update with its tunnels up. This gateway did not install updates."
		return d
	}
	d.Action, d.Note = Wait, "This gateway waits for "+p.Name+". It installs updates when "+p.Name+" is back after its update and its tunnels are up."
	return d
}

// Follow decides about a run of the other member that is to be followed
// (the button in a cluster): this member installs all waiting updates when
// the other is back and its tunnels are up, once, and at most FollowWait
// after the other's run was asked.
func Follow(now time.Time, p *Peer, o Order, own *Run) Decision {
	if p == nil || p.Run == nil || !p.Run.Follow || p.Run.ID == o.Followed {
		return Decision{}
	}
	// D386: followed already, also when order.json could not be written.
	if own != nil && own.Followed == p.Run.ID {
		return Decision{}
	}
	r := p.Run
	d := Decision{Followed: r.ID}
	age := now.Sub(time.Unix(r.Asked, 0))
	if age >= 24*time.Hour {
		// Of long ago: the members were apart. Nothing to say.
		d.Action = Skip
		return d
	}
	if own.Active() {
		return Decision{Action: Wait}
	}
	switch {
	case r.Phase == PhaseFailed:
		d.Action, d.Note = Skip, "The update of "+p.Name+" failed. This gateway did not install updates."
	case r.Back() && age < FollowWait:
		d.Action, d.After, d.Note = Start, p.Name, "Started after "+p.Name+" was back and its tunnels were up."
	case age >= FollowWait:
		d.Action, d.Note = Skip, p.Name+" did not say in 2 hours that it is back after its update with its tunnels up. This gateway did not install updates."
	default:
		d.Action, d.Note = Wait, "This gateway waits for "+p.Name+". It installs updates when "+p.Name+" is back after its update and its tunnels are up."
	}
	return d
}

// CanStart says why an admin cannot start a run now: one runs here, this
// member is not back with its tunnels up yet (D386, as D374 says), or the
// other member is not there for its tunnels. In a cluster one member must
// always be there.
func CanStart(now time.Time, own *Run, p *Peer) error {
	if own.Active() {
		return errors.New("the gateway installs updates now. Wait until the update is done")
	}
	if own.busy() {
		return errors.New("the gateway is not back with its tunnels up after its last update. Wait until its tunnels are up, or until 2 hours after the update")
	}
	if p.fresh(now) && p.Run.busy() {
		return errors.New(p.Name + " installs updates now, or is not back with its tunnels up yet. Wait until it is back. In a cluster, only one member installs updates at a time")
	}
	return nil
}
