// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package syncmeta

import (
	"path/filepath"
	"testing"
)

func TestTheRecordFollowsTheContent(t *testing.T) {
	tr := &Tracker{Path: filepath.Join(t.TempDir(), "meta.json")}
	m, err := tr.State("none", true)
	if err != nil || m.Revision != 0 || m.Synced != m.Hash {
		t.Fatalf("empty content is revision 0 and lacks nothing: %+v %v", m, err)
	}
	if m, _ = tr.State("a", false); m.Revision != 1 || m.Synced == m.Hash {
		t.Fatalf("%+v", m)
	}
	if again, _ := tr.State("a", false); again != m {
		t.Fatalf("looking again changed it: %+v", again)
	}
	if m, _ = tr.Out("a", false, 7); m.Revision != 7 {
		t.Fatalf("%+v", m)
	}
	_ = tr.SetSynced("a")
	if m, _ = tr.State("a", false); m.Synced != "a" || m.Revision != 7 {
		t.Fatalf("%+v", m)
	}
	// A change after being in step is the next revision, and no longer in step.
	if m, _ = tr.State("b", false); m.Revision != 8 || m.Synced == m.Hash {
		t.Fatalf("%+v", m)
	}
	_ = tr.Raise(11)
	if m, _ = tr.State("b", false); m.Revision != 12 || !m.Force {
		t.Fatalf("%+v", m)
	}
	_ = tr.SetAdopt(true)
	if m, _ = tr.State("b", false); !m.Adopt || m.Force || m.Synced != "" {
		t.Fatalf("%+v", m)
	}
	_ = tr.Took(20, "c")
	if m, _ = tr.State("c", false); m.Revision != 20 || m.Synced != "c" || m.Adopt {
		t.Fatalf("%+v", m)
	}
}

// A record of the same content and something more goes on from the other's
// number, once (D362).
func TestBegin(t *testing.T) {
	dir := t.TempDir()
	a, b := &Tracker{Path: filepath.Join(dir, "a")}, &Tracker{Path: filepath.Join(dir, "b")}
	_ = a.Took(448, "x")
	if err := b.Begin(a); err != nil {
		t.Fatal(err)
	}
	if m, _ := b.State("x and keys", false); m.Revision != 449 || m.Synced != "" {
		t.Fatalf("%+v", m)
	}
	_ = a.Took(900, "y")
	_ = b.Begin(a)
	if m, _ := b.State("x and keys", false); m.Revision != 449 {
		t.Fatalf("begun twice: %+v", m)
	}
}
