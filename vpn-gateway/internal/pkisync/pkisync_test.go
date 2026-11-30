// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package pkisync

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, s *Store, name, text string) {
	t.Helper()
	p := filepath.Join(s.StateDir, dirName, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEveryChangeIsARevision(t *testing.T) {
	s := &Store{StateDir: t.TempDir()}
	m, err := s.State()
	if err != nil || m.Revision != 0 || m.Hash != m.Synced {
		t.Fatalf("an empty PKI is revision 0 and lacks nothing: %+v %v", m, err)
	}
	write(t, s, "store/x509/a.pem", "A")
	m, _ = s.State()
	if m.Revision != 1 || m.Hash == m.Synced {
		t.Fatalf("a first certificate: %+v", m)
	}
	// Looking again changes nothing.
	if again, _ := s.State(); again != m {
		t.Fatalf("%+v, then %+v", m, again)
	}
	write(t, s, "ca/ca/CA-1/index.json", "{}")
	if m, _ = s.State(); m.Revision != 2 {
		t.Fatalf("%+v", m)
	}
	// Sent: the number is one neither member has used.
	out, files, err := s.Out(7)
	if err != nil || out.Revision != 7 || len(files) != 2 {
		t.Fatalf("%+v %v %v", out, files, err)
	}
	_ = s.SetSynced(out.Hash)
	if m, _ = s.State(); m.Synced != m.Hash || m.Revision != 7 {
		t.Fatalf("%+v", m)
	}
	_ = s.Raise(9)
	if m, _ = s.State(); m.Revision != 10 || !m.Force {
		t.Fatalf("%+v", m)
	}
	_ = s.SetAdopt(true)
	if m, _ = s.State(); !m.Adopt || m.Force || m.Synced != "" {
		t.Fatalf("%+v", m)
	}
}

func TestTheOtherMembersPKIReplacesThisOne(t *testing.T) {
	a, b := &Store{StateDir: t.TempDir()}, &Store{StateDir: t.TempDir()}
	write(t, a, "store/x509/site.pem", "cert")
	write(t, a, "store/private/site.pem", "key")
	write(t, a, "ca/ca/CA-1/index.json", "{}")
	write(t, b, "store/x509/old.pem", "old")
	m, files, err := a.Out(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Take(files, m.Revision); err != nil {
		t.Fatal(err)
	}
	got, _ := b.State()
	if got.Hash != m.Hash || got.Synced != m.Hash || got.Revision != m.Revision {
		t.Fatalf("%+v, sent %+v", got, m)
	}
	if _, err := os.Stat(filepath.Join(b.StateDir, dirName, "store", "x509", "old.pem")); err == nil {
		t.Error("a certificate the other member does not have is still there")
	}
	// What was replaced is kept, and what arrived is for root only.
	if kept, _ := os.ReadFile(filepath.Join(b.StateDir, beforeName, "store", "x509", "old.pem")); string(kept) != "old" {
		t.Error("the PKI that was replaced is not kept")
	}
	fi, err := os.Stat(filepath.Join(b.StateDir, dirName, "store", "private", "site.pem"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi, err)
	}
	if fi, _ := os.Stat(filepath.Join(b.StateDir, dirName)); fi.Mode().Perm() != 0o700 {
		t.Errorf("the PKI directory: %v", fi.Mode().Perm())
	}
}

func TestOnlyAPKIIsTaken(t *testing.T) {
	s := &Store{StateDir: t.TempDir()}
	write(t, s, "store/x509/mine.pem", "mine")
	for _, name := range []string{
		"../meta.json", "store/../../etc/passwd", "/etc/passwd", "elsewhere/a.pem", "store",
		"store/x509/.hidden", "store//a.pem", "store/a/b/c/d/e/f.pem", "store/x509/a b.pem",
	} {
		if err := s.Take(map[string][]byte{name: []byte("x")}, 3); err == nil {
			t.Errorf("%q was taken", name)
		}
	}
	if err := s.Take(map[string][]byte{"store/x509/a": []byte("x"), "store/x509/a/b": []byte("y")}, 3); err == nil {
		t.Error("a name that is a file and a directory was taken")
	}
	if err := s.Take(map[string][]byte{"store/x509/big.pem": make([]byte, MaxBytes+1)}, 3); err == nil {
		t.Error("a PKI past the limit was taken")
	}
	if b, _ := os.ReadFile(filepath.Join(s.StateDir, dirName, "store", "x509", "mine.pem")); string(b) != "mine" {
		t.Error("a refused PKI changed this one")
	}
}

func TestAnInterruptedReplacementIsFinished(t *testing.T) {
	s := &Store{StateDir: t.TempDir()}
	if err := os.MkdirAll(filepath.Join(s.StateDir, newName, "store", "x509"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(s.StateDir, newName, "store", "x509", "a.pem"), []byte("A"), 0o600)
	s.Recover()
	if files, _ := s.Files(); string(files["store/x509/a.pem"]) != "A" {
		t.Fatalf("%v", files)
	}
}
