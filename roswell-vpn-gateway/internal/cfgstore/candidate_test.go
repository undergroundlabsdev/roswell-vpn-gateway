// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package cfgstore

import (
	"fmt"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
)

func noticed(text string) *config.Config {
	c := config.New()
	c.LoginNotice = &text
	return c
}

// The candidate's revision goes up with what Candidate returns, and who
// changed it is known (F50, D363).
func TestTheRevisionOfTheCandidate(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	at := s.CandidateRevision()
	if at == 0 {
		t.Fatal("0 is none")
	}
	step := func(what string, up bool, f func() error) {
		t.Helper()
		if err := f(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := s.CandidateRevision(); (got > at) != up {
			t.Errorf("%s: revision %d after %d", what, got, at)
		} else {
			at = got
		}
	}
	other := func(what string, seen int, by, who string, want bool) {
		t.Helper()
		if got, changed := s.ChangedSince(seen, by); changed != want || got != who {
			t.Errorf("%s: changed %v by %q, want %v by %q", what, changed, got, want, who)
		}
	}
	start := at
	step("a save", true, func() error { return s.PutCandidate(noticed("a"), "alice", false) })
	other("alice's own", start, "alice", "", false)
	other("alice's, for bob", start, "bob", "alice", true)
	other("bob has seen it", at, "bob", "", false)
	step("the same again", true, func() error { return s.PutCandidate(noticed("a"), "alice", false) })
	afterAlice := at
	step("a save by bob", true, func() error { return s.PutCandidate(noticed("b"), "bob", false) })
	other("bob's, for alice", afterAlice, "alice", "bob", true)
	step("a save by alice", true, func() error { return s.PutCandidate(noticed("c"), "alice", false) })
	other("bob's before alice's own", afterAlice, "alice", "bob", true)
	other("a number never given out", at+1, "alice", "", true)
	// A commit leaves the candidate what it is.
	step("a commit", false, func() error { c, _ := s.Candidate(); return s.Promote(c, now, "bob") })
	step("a save", true, func() error { return s.PutCandidate(noticed("c2"), "alice", false) })
	step("a commit", false, func() error { c, _ := s.Candidate(); return s.Promote(c, now, "bob") })
	step("a discard of nothing", false, func() error { return s.DiscardBy("bob") })
	step("a save", true, func() error { return s.PutCandidate(noticed("d"), "alice", false) })
	step("a discard", true, func() error { return s.DiscardBy("alice") })
	step("a revision", true, func() error { return s.LoadRevision(s.History()[0].ID, "alice") })
	// What arrives from the other member changes the candidate when none
	// waits, and not one that does.
	b, _ := noticed("e").Marshal()
	step("the other member's, a candidate waiting", false, func() error { return s.Take(b, 50, now, "gw2") })
	step("a discard", true, func() error { return s.DiscardBy("alice") })
	seen := at
	b, _ = noticed("f").Marshal()
	step("the other member's, none waiting", true, func() error { return s.Take(b, 51, now, "gw2") })
	other("the other member's, for alice", seen, "alice", "", true)
	// Many names stay bounded, and nobody's change is lost for that.
	seen = at
	for i := 0; i < 3*maxChangers; i++ {
		if err := s.PutCandidate(noticed("x"), fmt.Sprint("admin", i), false); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(s.Meta().CandidateBy); n > maxChangers {
		t.Errorf("%d names kept", n)
	}
	if _, changed := s.ChangedSince(seen, "alice"); !changed {
		t.Error("changes were forgotten")
	}
}

// A candidate into which a secret was typed is a change until it is
// committed or discarded, also when it equals what runs (F58, D363).
func TestATypedSecretWaits(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Promote(noticed("a"), time.Now(), "alice"); err != nil {
		t.Fatal(err)
	}
	pending := func(what string, want bool) {
		t.Helper()
		if s.Pending() != want {
			t.Errorf("%s: pending %v", what, !want)
		}
	}
	put := func(typed bool) {
		if err := s.PutCandidate(noticed("a"), "alice", typed); err != nil {
			t.Fatal(err)
		}
	}
	put(false)
	pending("no change", false)
	put(true)
	pending("a secret typed", true)
	put(false)
	pending("then a save without one", true)
	if err := s.Discard(); err != nil {
		t.Fatal(err)
	}
	pending("discarded", false)
	put(false)
	pending("begun again", false)
	put(true)
	c, _ := s.Candidate()
	if err := s.Promote(c, time.Now(), "alice"); err != nil {
		t.Fatal(err)
	}
	pending("committed", false)
	put(false)
	pending("begun after the commit", false)
}
