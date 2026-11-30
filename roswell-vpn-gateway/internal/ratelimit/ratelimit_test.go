// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

func TestWindow(t *testing.T) {
	w := &Window{Max: 3, Per: time.Minute}
	for i := 0; i < 3; i++ {
		if !w.Allow("a", t0) {
			t.Fatalf("attempt %d refused", i+1)
		}
	}
	if w.Allow("a", t0.Add(time.Second)) {
		t.Fatal("a fourth attempt in the minute was allowed")
	}
	if !w.Allow("b", t0) {
		t.Fatal("another key was refused")
	}
	if !w.Allow("a", t0.Add(time.Minute)) {
		t.Fatal("still refused a minute later")
	}
}

// A full table does not start again empty (D296): the key that is at its
// limit stays there while a flood of new keys comes in.
func TestWindowFullKeepsTheBusy(t *testing.T) {
	w := &Window{Max: 2, Per: time.Minute, Size: 100}
	w.Allow("victim", t0)
	w.Allow("victim", t0)
	for i := 0; i < 99; i++ {
		w.Allow(fmt.Sprintf("x%d", i), t0.Add(time.Second))
	}
	if w.Allow("victim", t0.Add(2*time.Second)) {
		t.Fatal("filling the table reset the limit")
	}
	if len(w.m) > 100 {
		t.Fatalf("%d keys kept", len(w.m))
	}
	// Past the size, the key seen longest ago goes, not all of them.
	for i := 0; i < 50; i++ {
		w.Allow(fmt.Sprintf("y%d", i), t0.Add(3*time.Second))
	}
	if len(w.m) > 100 {
		t.Fatalf("%d keys kept", len(w.m))
	}
	if _, ok := w.m["y49"]; !ok {
		t.Fatal("the newest key was not kept")
	}
}

func TestLockout(t *testing.T) {
	l := &Lockout{Max: 3, Period: 15 * time.Minute}
	for i := 0; i < 3; i++ {
		if l.Locked("n", t0) {
			t.Fatalf("locked after %d failures", i)
		}
		l.Failed("n", t0)
	}
	if !l.Locked("n", t0.Add(time.Minute)) {
		t.Fatal("not locked after 3 failures")
	}
	if l.Locked("n", t0.Add(15*time.Minute)) {
		t.Fatal("still locked after the period")
	}
	l.Failed("m", t0)
	l.Forget("m")
	l.Failed("m", t0)
	l.Failed("m", t0)
	if l.Locked("m", t0) {
		t.Fatal("a success did not end the count")
	}
}

// Filling the table with new names does not unlock a locked one (M4).
func TestLockoutFullKeepsTheLocked(t *testing.T) {
	l := &Lockout{Max: 2, Period: 15 * time.Minute, Size: 50}
	l.Failed("victim", t0)
	l.Failed("victim", t0)
	for i := 0; i < 500; i++ {
		l.Failed(fmt.Sprintf("x%d", i), t0.Add(time.Second))
	}
	if !l.Locked("victim", t0.Add(2*time.Second)) {
		t.Fatal("filling the table unlocked a name")
	}
	if len(l.m) > 50 {
		t.Fatalf("%d keys kept", len(l.m))
	}
}

func TestSource(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":            "192.0.2.7",
		"::ffff:192.0.2.7":     "192.0.2.7",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::1": "2001:db8:1:2::/64",
		"fe80::1%eth0":         "fe80::/64",
		"not an address":       "?",
		"":                     "?",
	} {
		if got := Source(in); got != want {
			t.Errorf("Source(%q) = %q, want %q", in, got, want)
		}
	}
}
