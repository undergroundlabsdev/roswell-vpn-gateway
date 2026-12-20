// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package ratelimit

import (
	"sync"
	"time"
)

// What bounds guessing at one name from many addresses (D361). Each address
// is locked out for the name after a few failures (Lockout), and that alone
// would give whoever has many addresses a few guesses with each. So the
// failures of all of them are counted together too, and past HoldFailures
// the name waits: a minute, then two, four, up to HoldMost while it goes
// on.
//
// The count leaks one failure every HoldLeak, which is as fast as one
// address can add them (5 in 15 minutes): one address never makes the name
// wait for the others.
//
// The bound, over any number of addresses: 20 guesses an hour for as long
// as it goes on, and no more than 60 in the first hour.
const (
	HoldFailures = 10
	HoldLeak     = 3 * time.Minute
	HoldFirst    = time.Minute
	HoldMost     = 30 * time.Minute
)

// Hold is the count of one name.
type Hold struct {
	Failures int
	Last     time.Time // the last failure that was counted
	Until    time.Time // the name waits until then
	Level    int       // how many waits came one after the other
}

// Held reports whether the name waits at now. It never does for longer than
// HoldMost: a wait that ends later was set while the clock was ahead (D364).
func (h Hold) Held(now time.Time) bool {
	return now.Before(h.Until) && !h.Until.After(now.Add(HoldMost))
}

// At is the count as it is at now: a wait that has run out cleared it, what
// is left leaks, and each HoldMost without a failure takes one off how long
// the next wait is. What a clock that was ahead left behind is nothing.
func (h Hold) At(now time.Time) Hold {
	if h.Held(now) {
		return h
	}
	if far := now.Add(HoldMost); h.Until.After(far) || h.Last.After(far) {
		return Hold{}
	}
	if !h.Until.IsZero() {
		h.Failures, h.Last, h.Until = 0, h.Until, time.Time{}
	}
	if quiet := now.Sub(h.Last); quiet > 0 {
		h.Failures = max(0, h.Failures-int(quiet/HoldLeak))
		h.Level = max(0, h.Level-int(quiet/HoldMost))
	}
	return h
}

// Failed counts a failure; not one made while the name waits, which was
// not checked.
func (h Hold) Failed(now time.Time) Hold {
	if h.Held(now) {
		return h
	}
	h = h.At(now)
	h.Failures, h.Last = h.Failures+1, now
	if h.Failures >= HoldFailures {
		wait := HoldMost
		if h.Level < 10 {
			wait = min(HoldFirst<<h.Level, HoldMost)
		}
		h.Until, h.Level = now.Add(wait), h.Level+1
	}
	return h
}

// Undo takes back a failure that was counted before it was checked and was
// none. was is the count before, made the count after it.
func (h Hold) Undo(was, made Hold) Hold {
	if h.Failures == made.Failures && h.Level == made.Level && h.Last.Equal(made.Last) && h.Until.Equal(made.Until) {
		return was // nothing came between
	}
	if !made.Until.Equal(was.Until) && h.Until.Equal(made.Until) {
		h.Until, h.Level = was.Until, was.Level
	}
	h.Failures = max(0, h.Failures-1)
	return h
}

// Holds are the counts of many names, in a table of bounded size.
type Holds struct {
	Size int // names kept at most; 0: 10,000

	mu sync.Mutex
	m  map[string]Hold
}

// Held reports whether a name waits at now.
func (t *Holds) Held(name string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[name].Held(now)
}

// Failed counts a failure of a name.
func (t *Holds) Failed(name string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.failed(name, now)
}

func (t *Holds) failed(name string, now time.Time) Hold {
	if t.m == nil {
		t.m = map[string]Hold{}
	}
	if _, ok := t.m[name]; !ok {
		t.makeRoom(now)
	}
	t.m[name] = t.m[name].Failed(now)
	return t.m[name]
}

// Try counts a failure of a name before the attempt is checked, as Lockout's
// does (D363); false when the name waits, and then nothing is counted.
func (t *Holds) Try(name string, now time.Time) (undo func(), ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	was := t.m[name]
	if was.Held(now) {
		return nil, false
	}
	made := t.failed(name, now)
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if h, ok := t.m[name]; ok {
			t.m[name] = h.Undo(was, made)
		}
	}, true
}

// makeRoom leaves room for one more name, as Lockout's does: what is over
// is forgotten first, then what does not wait and failed longest ago, and
// names that wait last.
func (t *Holds) makeRoom(now time.Time) {
	size := t.Size
	if size <= 0 {
		size = 10000
	}
	if len(t.m) < size {
		return
	}
	victim, vHeld, found := "", false, false
	var vAt time.Time
	for k, h := range t.m {
		held := h.Held(now)
		if a := h.At(now); !held && a.Failures == 0 && a.Level == 0 {
			delete(t.m, k)
			continue
		}
		at := h.Last
		if held {
			at = h.Until
		}
		if !found || vHeld && !held || vHeld == held && at.Before(vAt) {
			victim, vHeld, vAt, found = k, held, at, true
		}
	}
	if len(t.m) >= size {
		delete(t.m, victim)
	}
}
