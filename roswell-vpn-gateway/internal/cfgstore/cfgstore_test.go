// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package cfgstore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
)

func TestLifecycle(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Running()
	if err != nil || len(r.VirtualRouters) != 1 {
		t.Fatalf("a new gateway runs the empty configuration: %+v %v", r, err)
	}
	if s.Pending() {
		t.Fatal("pending without a candidate")
	}
	c := config.New()
	c.VirtualRouters = append(c.VirtualRouters, config.VirtualRouter{Name: "VR-02"})
	if err := s.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if !s.Pending() {
		t.Fatal("not pending after a change")
	}
	if got, _ := s.Candidate(); len(got.VirtualRouters) != 2 {
		t.Fatal("candidate not kept")
	}
	if got, _ := s.Running(); len(got.VirtualRouters) != 1 {
		t.Fatal("the running configuration changed before a commit")
	}
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	if err := s.Promote(c, now, "test"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Running(); len(got.VirtualRouters) != 2 || s.Pending() {
		t.Fatal("promote did not take")
	}
	if len(s.Revisions()) != 0 {
		t.Fatal("the first commit has nothing to keep as a revision")
	}
	if err := s.Promote(config.New(), now.Add(time.Second), "test"); err != nil {
		t.Fatal(err)
	}
	if len(s.Revisions()) != 1 {
		t.Fatalf("revisions %v", s.Revisions())
	}
	if err := s.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if err := s.Discard(); err != nil || s.Pending() {
		t.Fatal("discard")
	}
	fi, _ := os.Stat(filepath.Join(dir, dirName, running))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

func TestRevisionsArePruned(t *testing.T) {
	s, _ := Open(t.TempDir())
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	for i := 0; i < keep+10; i++ {
		if err := s.Promote(config.New(), now.Add(time.Duration(i)*time.Second), "test"); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(s.Revisions()); n != keep {
		t.Fatalf("%d revisions kept, want %d", n, keep)
	}
	// Each kept revision has its note of who and when, and no more.
	if files, _ := os.ReadDir(filepath.Join(s.dir, revisions)); len(files) != 2*keep {
		t.Fatalf("%d files in revisions, want %d", len(files), 2*keep)
	}
}

func TestAStoreOfBeforeIsConvertedToThisGatewaysOwn(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A gateway of before: its files have no sections.
	old := []byte("interfaces:\n  - {label: OUT-0001, addresses: [192.0.2.1/24]}\nvirtual_routers: [{name: VR-01}]\n")
	if err := os.WriteFile(filepath.Join(dir, dirName, running), old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, dirName, candidate), append(old, []byte("tags: [{name: x, color: red}]\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	s.SetGateway("cf61d42d-5d44-4c47-9bd8-63845817669d", "gw1")
	done, err := s.Migrate(time.Now())
	if err != nil || len(done) != 2 {
		t.Fatalf("%v %v", done, err)
	}
	for _, name := range []string{running, candidate} {
		b, _ := os.ReadFile(filepath.Join(dir, dirName, name))
		if !strings.Contains(string(b), "schema_version: 2") || !strings.Contains(string(b), "uuid: cf61d42d-5d44-4c47-9bd8-63845817669d") || !strings.Contains(string(b), "192.0.2.1/24") {
			t.Errorf("%s:\n%s", name, b)
		}
	}
	// The running configuration as it was is kept as a revision.
	revs := s.Revisions()
	if len(revs) != 1 {
		t.Fatalf("revisions: %v", revs)
	}
	if kept, _ := os.ReadFile(filepath.Join(dir, dirName, revisions, revs[0])); string(kept) != string(old) {
		t.Errorf("the revision is not the file as it was:\n%s", kept)
	}
	// What is read is still this gateway's configuration, and a candidate still waits.
	c, err := s.Running()
	if err != nil || len(c.Interfaces) != 1 || c.Interfaces[0].Addresses[0] != "192.0.2.1/24" || c.Gateway() == "" {
		t.Fatalf("%v %+v", err, c)
	}
	if !s.Pending() {
		t.Error("the candidate was lost in the conversion")
	}
	// A second run finds nothing to do.
	if done, err := s.Migrate(time.Now()); err != nil || len(done) != 0 {
		t.Errorf("a second conversion: %v %v", done, err)
	}
	// A new gateway, with no file yet, writes the new format from its first commit.
	fresh, _ := Open(t.TempDir())
	fresh.SetGateway("6a3f3c69-7b58-4281-91e5-21804272c91e", "gw2")
	first, _ := fresh.Running()
	if err := fresh.Promote(first, time.Now(), "test"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(fresh.dir, running)); !strings.Contains(string(b), "schema_version: 2") || !strings.Contains(string(b), "name: gw2") {
		t.Errorf("a new gateway's first file:\n%s", b)
	}
}

func TestRevisionsAndWhatWasInStep(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.SetGateway("cf61d42d-5d44-4c47-9bd8-63845817669d", "gw1")
	if m := s.Meta(); m.Revision != 0 || m.Synced != "" {
		t.Fatalf("%+v", m)
	}
	_, none := s.RunningText()
	// Each commit is the next revision.
	c, _ := s.Running()
	if err := s.Promote(c, time.Now(), "test"); err != nil {
		t.Fatal(err)
	}
	text1, hash1 := s.RunningText()
	if m := s.Meta(); m.Revision != 1 || hash1 == none || len(text1) == 0 {
		t.Fatalf("%+v", m)
	}
	// A candidate remembers the revision it was begun on, and is fresh.
	c, _ = s.Running()
	c.Tags = append(c.Tags, config.Tag{Name: "x", Color: "red"})
	if err := s.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if s.Stale() || s.Meta().CandidateBase != 1 {
		t.Fatalf("a new candidate is stale: %+v", s.Meta())
	}
	// A configuration taken from the other member is stored byte for byte
	// with its number, and is then what is in step.
	theirs := []byte("schema_version: 2\nvirtual_routers:\n  - name: VR-07\ngateways:\n  - uuid: 6a3f3c69-7b58-4281-91e5-21804272c91e\n    name: gw2\n")
	if err := s.Take(theirs, 5, time.Now(), "test"); err != nil {
		t.Fatal(err)
	}
	got, hash := s.RunningText()
	if string(got) != string(theirs) || s.Meta().Revision != 5 || s.Meta().Synced != hash || s.Meta().Adopt {
		t.Fatalf("%+v\n%s", s.Meta(), got)
	}
	// This gateway reads it as its own view: the common part, no section of its own.
	if view, err := s.Running(); err != nil || view.VirtualRouters[0].Name != "VR-07" || view.HasSection() {
		t.Fatalf("%v", err)
	}
	// The candidate that waited was begun on revision 1: it is stale now.
	if !s.Stale() {
		t.Error("a candidate begun before the other member's configuration arrived is not stale")
	}
	if len(s.Revisions()) < 1 {
		t.Error("the configuration that was replaced is not kept")
	}
	// The next commit here is revision 6, and leaves what was in step behind.
	_ = s.Discard()
	c, _ = s.Running()
	if err := s.Promote(c, time.Now(), "test"); err != nil {
		t.Fatal(err)
	}
	if _, now := s.RunningText(); s.Meta().Revision != 6 || now == s.Meta().Synced || s.Stale() {
		t.Fatalf("%+v", s.Meta())
	}
	_ = s.SetSynced("abc")
	_ = s.SetAdopt(true)
	if m := s.Meta(); !m.Adopt || m.Synced != "" {
		t.Errorf("%+v", m)
	}
	// The admin's choice of this member's configuration is kept until the
	// other member has taken it, also over a restart.
	_ = s.Raise(9)
	if m := s.Meta(); m.Revision != 10 || !m.Force || m.Adopt {
		t.Errorf("%+v", m)
	}
	_ = s.SetSynced("def")
	if m := s.Meta(); m.Force || m.Synced != "def" {
		t.Errorf("%+v", m)
	}
}

// The history says who made each kept revision running, and when, and a
// kept revision can be read and loaded into the candidate (D318).
func TestHistory(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	first := config.New()
	first.VirtualRouters = append(first.VirtualRouters, config.VirtualRouter{Name: "VR-02"})
	if err := s.Promote(first, t0, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.Promote(config.New(), t0.Add(time.Hour), "bob"); err != nil {
		t.Fatal(err)
	}
	h := s.History()
	if len(h) != 1 {
		t.Fatalf("history: %+v", h)
	}
	if r := h[0]; r.Number != 1 || r.By != "alice" || !r.Since.Equal(t0) || !r.Until.Equal(t0.Add(time.Hour)) || r.ID == "" {
		t.Errorf("revision: %+v", r)
	}
	text, err := s.RevisionText(h[0].ID)
	if err != nil || !strings.Contains(string(text), "VR-02") {
		t.Errorf("text of the revision: %v\n%s", err, text)
	}
	if err := s.LoadRevision(h[0].ID, "alice"); err != nil {
		t.Fatal(err)
	}
	cand, _ := s.Candidate()
	if !s.Pending() || len(cand.VirtualRouters) != 2 {
		t.Errorf("the loaded revision is not the candidate: %+v", cand.VirtualRouters)
	}
	for _, bad := range []string{"../running", "x/y", "", "nope"} {
		if _, err := s.RevisionText(bad); err == nil {
			t.Errorf("revision %q was read", bad)
		}
	}
}
