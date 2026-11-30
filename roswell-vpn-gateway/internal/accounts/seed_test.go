// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package accounts

import (
	"path/filepath"
	"testing"
)

// A store that never had an account gets "admin" with the initial
// password, to be changed at the first login, once in its life (D253).
func TestSeed(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.Iterations = 1000
	if made, err := s.Seed(); err != nil || !made {
		t.Fatalf("first: %v %v", made, err)
	}
	a, err := s.CheckPasswordOf(InitialName, InitialPassword)
	if err != nil || a.Role != RoleSuperuser || !a.MustChange || a.MFA {
		t.Fatalf("the first account: %+v %v", a, err)
	}
	if !s.SamePassword(InitialName, InitialPassword) || s.SamePassword(InitialName, "another-password") {
		t.Error("the password is not told from another")
	}
	// The flag goes with the cluster's sync, and with a new password.
	data, _, err := s.Export()
	if err != nil {
		t.Fatal(err)
	}
	other, err := Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Import(data); err != nil {
		t.Fatal(err)
	}
	if b, err := other.Get(InitialName); err != nil || !b.MustChange {
		t.Errorf("on the other member: %+v %v", b, err)
	}
	if err := s.SetPassword(InitialName, "my-own-password-1"); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Get(InitialName); a.MustChange {
		t.Error("a chosen password must still be changed")
	}
	if data, _, err = s.Export(); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Import(data); err != nil {
		t.Fatal(err)
	}
	if b, _ := other.Get(InitialName); b.MustChange {
		t.Error("the other member still asks for a change")
	}
	// Never again: not with accounts, and not after the last one is gone.
	if made, _ := s.Seed(); made {
		t.Error("seeded twice")
	}
	if _, err := s.db.Exec(`DELETE FROM accounts`); err != nil {
		t.Fatal(err)
	}
	if made, _ := s.Seed(); made {
		t.Error("the known password came back after the accounts were gone")
	}
	// A store that has accounts already (a gateway of before) gets none.
	old, err := Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	old.Iterations = 1000
	if err := old.Create("gf", RoleSuperuser, "a-password-of-mine"); err != nil {
		t.Fatal(err)
	}
	if made, err := old.Seed(); made || err != nil {
		t.Errorf("a store with accounts: %v %v", made, err)
	}
	if _, err := old.Get(InitialName); err == nil {
		t.Error("admin was added beside the accounts of before")
	}
}

// The setup wizard's first account has the admin's own password, kept at
// the first login; the initial password never works, and Seed adds
// nothing afterwards (D305).
func TestFirst(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.Iterations = 1000
	if err := s.First(InitialPassword); err == nil {
		t.Fatal("the initial password was taken")
	}
	if err := s.First("short"); err == nil {
		t.Fatal("a short password was taken")
	}
	if err := s.First("chosen-in-the-wizard"); err != nil {
		t.Fatal(err)
	}
	a, err := s.CheckPasswordOf(InitialName, "chosen-in-the-wizard")
	if err != nil || a.Role != RoleSuperuser || a.MustChange {
		t.Fatalf("the first account: %+v %v", a, err)
	}
	if made, err := s.Seed(); err != nil || made {
		t.Fatalf("Seed after First: %v %v", made, err)
	}
	if _, err := s.CheckPasswordOf(InitialName, InitialPassword); err == nil {
		t.Fatal("the initial password works")
	}
	// Setup undone and run again: the new password replaces the old.
	if err := s.First("chosen-the-second-time"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckPasswordOf(InitialName, "chosen-the-second-time"); err != nil {
		t.Fatal(err)
	}
}
