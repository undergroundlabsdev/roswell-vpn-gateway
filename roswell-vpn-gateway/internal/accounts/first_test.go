// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package accounts

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func openAt(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.Iterations = 1000
	return s
}

// given makes the account a release before 1.12 made by itself: its
// password was given out with the product, and nobody has changed it.
func given(t *testing.T, s *Store, password string) {
	t.Helper()
	if err := s.Create(InitialName, RoleSuperuser, password); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE accounts SET must_change=1 WHERE name=?`, InitialName); err != nil {
		t.Fatal(err)
	}
}

// The first account has the password the admin chose; run again, setup
// replaces it (D305).
func TestFirst(t *testing.T) {
	s := openAt(t, filepath.Join(t.TempDir(), "a.db"))
	if err := s.First("short"); err == nil {
		t.Fatal("a short password was taken")
	}
	for _, pw := range []string{"chosen-in-the-wizard", "chosen-the-second-time"} {
		if err := s.First(pw); err != nil {
			t.Fatal(err)
		}
		if a, err := s.CheckPasswordOf(InitialName, pw, here); err != nil || a.Role != RoleSuperuser || a.NoPassword {
			t.Fatalf("the first account: %+v %v", a, err)
		}
	}
	if _, err := s.CheckPasswordOf(InitialName, "chosen-in-the-wizard", here); err == nil {
		t.Error("the password of the setup before still works")
	}
}

// A store that was lost, or never had an account, has none, and no
// password anybody could know (F2, D362).
func TestANewStoreHasNoAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	openAt(t, path).Close()
	if list, err := openAt(t, path).List(); err != nil || len(list) != 0 {
		t.Fatalf("%+v %v", list, err)
	}
}

// The account a release before 1.12 made with a password that is the same
// on every gateway stays at the upgrade, but that password opens nothing:
// one must be set on the gateway first (D362). Both members of a cluster
// come to the same bytes, so that neither counts as changed.
func TestAPasswordThatWasGivenOutStopsWorking(t *testing.T) {
	const out = "given-out-with-the-product"
	var exports [][]byte
	for i := 0; i < 2; i++ {
		path := filepath.Join(t.TempDir(), "a.db")
		s := openAt(t, path)
		s.Now = func() time.Time { return time.Unix(1700000000, 0) }
		given(t, s, out)
		// Also while the store is open: an account may come from the other
		// member of a cluster that runs an earlier release.
		if _, err := s.CheckPasswordOf(InitialName, out, here); !errors.Is(err, ErrLogin) {
			t.Fatalf("the password that was given out was accepted: %v", err)
		}
		s.Close()
		s = openAt(t, path)
		a, err := s.Get(InitialName)
		if err != nil || !a.NoPassword || a.Role != RoleSuperuser {
			t.Fatalf("the account after the upgrade: %+v %v", a, err)
		}
		r, _ := s.get(InitialName)
		if h, _ := s.derive(out, r.salt, r.iter); bytes.Equal(h, r.hash) {
			t.Error("the password that was given out is still stored")
		}
		b, _, err := s.Export()
		if err != nil {
			t.Fatal(err)
		}
		exports = append(exports, b)
		if i == 0 {
			continue
		}
		if !bytes.Equal(exports[0], exports[1]) {
			t.Errorf("two members differ after the upgrade:\n%s\n%s", exports[0], exports[1])
		}
		// Setting a password makes it an account like any other, here and
		// on the other member.
		if err := s.SetPassword(InitialName, "my-own-password-1"); err != nil {
			t.Fatal(err)
		}
		if a, err := s.CheckPasswordOf(InitialName, "my-own-password-1", here); err != nil || a.NoPassword {
			t.Fatalf("with a password of its own: %+v %v", a, err)
		}
		b, _, _ = s.Export()
		other := openAt(t, filepath.Join(t.TempDir(), "b.db"))
		if _, err := other.Import(b); err != nil {
			t.Fatal(err)
		}
		if _, err := other.CheckPasswordOf(InitialName, "my-own-password-1", here); err != nil {
			t.Errorf("on the other member: %v", err)
		}
	}
}
