// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

// guesses plays addresses that guess at one name whenever they are let,
// every step, and counts the guesses that are checked; waited is the time
// the name was held.
func guesses(addresses int, step, total time.Duration) (checked int, waited time.Duration) {
	pairs := &Lockout{Max: 5, Period: 15 * time.Minute, Size: 1 << 20}
	var h Hold
	for at := time.Duration(0); at < total; at += step {
		now := t0.Add(at)
		if h.Held(now) {
			waited += step
		}
		for a := 0; a < addresses && !h.Held(now); a++ {
			key := fmt.Sprint(a)
			if pairs.Locked(key, now) {
				continue
			}
			pairs.Failed(key, now)
			h = h.Failed(now)
			checked++
		}
	}
	return checked, waited
}

// F4 (D361): one address never makes a name wait for the others, however
// it spreads its guesses.
func TestOneAddressHoldsNobodyUp(t *testing.T) {
	for _, step := range []time.Duration{time.Second, 20 * time.Second, time.Minute, 3 * time.Minute, 5 * time.Minute, 15 * time.Minute} {
		n, waited := guesses(1, step, 24*time.Hour)
		if waited != 0 {
			t.Errorf("a guess every %v from one address held the name up for %v", step, waited)
		}
		if n > 5*24*4+5 {
			t.Errorf("a guess every %v from one address: %d checked in a day", step, n)
		}
	}
}

// The bound over any number of addresses: 60 in the first hour, and 20 an
// hour for as long as it goes on.
func TestManyAddressesAreBounded(t *testing.T) {
	for _, addresses := range []int{2, 3, 20, 1000} {
		for _, step := range []time.Duration{time.Second, time.Minute, 3 * time.Minute} {
			if n, _ := guesses(addresses, step, time.Hour); n > 60 {
				t.Errorf("%d addresses, a round every %v: %d guesses in the first hour", addresses, step, n)
			}
			if n, _ := guesses(addresses, step, 24*time.Hour); n > 60+20*24 {
				t.Errorf("%d addresses, a round every %v: %d guesses in a day", addresses, step, n)
			}
		}
	}
	// Slower than the waits: a burst, then as long without as takes the
	// wait back to the first.
	var h Hold
	n, now := 0, t0
	for now.Sub(t0) < 24*time.Hour {
		for !h.Held(now) {
			h = h.Failed(now)
			n++
		}
		now = h.Until.Add(HoldMost)
	}
	if n > 60+20*24 {
		t.Errorf("bursts: %d guesses in a day", n)
	}
}

func TestHold(t *testing.T) {
	var h Hold
	fill := func(now time.Time) {
		for i := 0; i < HoldFailures; i++ {
			if h.Held(now) {
				t.Fatalf("held after %d failures", i)
			}
			h = h.Failed(now)
		}
	}
	// Each wait is longer, up to the longest, and ends by itself.
	now := t0
	for _, want := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
		fill(now)
		if got := h.Until.Sub(now); got != want*time.Minute {
			t.Fatalf("waits %v, not %v minutes", got, want)
		}
		now = h.Until
		if h.Held(now) || h.At(now).Failures != 0 {
			t.Fatal("the wait that ran out did not clear the count")
		}
	}
	// Quiet for long enough, it starts from the beginning.
	now = now.Add(7 * HoldMost)
	fill(now)
	if h.Until.Sub(now) != HoldFirst {
		t.Errorf("after a quiet time: waits %v", h.Until.Sub(now))
	}
	// The failure that was none takes its wait back.
	h = Hold{Failures: HoldFailures - 1, Last: t0}
	was := h
	h = h.Failed(t0)
	if made := h; !h.Held(t0) || h.Undo(was, made).Held(t0) || h.Undo(was, made).Failures != HoldFailures-1 || h.Undo(was, made).Level != 0 {
		t.Errorf("%+v", h.Undo(was, made))
	}
}

func TestTryAndUndo(t *testing.T) {
	l := &Lockout{Max: 3, Period: 15 * time.Minute}
	l.Failed("a", t0)
	l.Failed("a", t0)
	undo, ok := l.Try("a", t0)
	if !ok || !l.Locked("a", t0) {
		t.Fatal("the attempt is not counted before it is checked")
	}
	if _, ok := l.Try("a", t0); ok {
		t.Fatal("another attempt at the same moment got by")
	}
	if undo(); l.Locked("a", t0) {
		t.Fatal("the right one left the lock")
	}
	if l.Failed("a", t0); !l.Locked("a", t0) || l.LockedWith("", t0)["a"] != t0.Add(l.Period) {
		t.Fatal("the failures of before are forgotten")
	}
	// Failures long ago are over.
	l.Failed("b", t0)
	l.Failed("b", t0)
	if l.Failed("b", t0.Add(l.Period)); l.Locked("b", t0.Add(l.Period)) {
		t.Error("failures of a Period ago count")
	}
}

func TestHoldsKeepsWhatWaits(t *testing.T) {
	h := &Holds{Size: 50}
	for i := 0; i < HoldFailures; i++ {
		h.Failed("victim", t0)
	}
	for i := 0; i < 500; i++ {
		h.Failed(fmt.Sprint(i), t0.Add(time.Second))
	}
	if !h.Held("victim", t0.Add(2*time.Second)) || len(h.m) > 50 {
		t.Errorf("a full table forgot the name that waits (%d kept)", len(h.m))
	}
}

// A wait that was set while the clock was ahead, and stored, is over once it
// is right: nobody waits longer than the longest wait there is (D364).
func TestAWaitOfAClockThatWasAhead(t *testing.T) {
	ahead := t0.Add(5 * 365 * 24 * time.Hour)
	var h, some Hold
	for !h.Held(ahead) {
		h = h.Failed(ahead)
	}
	some = some.Failed(ahead)
	for _, h := range []Hold{h, some} {
		if h.Held(t0) || h.At(t0).Failures != 0 {
			t.Errorf("%+v counts now", h)
		}
		if h = h.Failed(t0); h.Failures != 1 || h.Held(t0) || !h.Last.Equal(t0) {
			t.Errorf("the next failure makes it %+v", h)
		}
	}
	// A clock that is put back a little ends no wait.
	if !h.Held(ahead.Add(-10 * time.Second)) {
		t.Error("a small correction ended the wait")
	}
}
