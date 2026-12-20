// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package accounts

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/totp"
)

const pw = "correct horse battery"

// here is the address a test logs in from, there another.
const (
	here  = "198.51.100.1"
	there = "198.51.100.2"
)

func open(t *testing.T) (*Store, *time.Time, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "accounts.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Unix(1700000000, 0)
	s.Now = func() time.Time { return now }
	s.Iterations = 1000 // the real count makes the tests slow
	return s, &now, path
}

func enrol(t *testing.T, s *Store, name string, now time.Time) []byte {
	t.Helper()
	secret, err := s.StartEnrolment(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmEnrolment(name, totp.Code(secret, totp.Step(now)), here, secret); err != nil {
		t.Fatal(err)
	}
	return secret
}

func TestLoginWithBothFactors(t *testing.T) {
	s, now, path := open(t)
	if err := s.Create("alice", RoleSuperuser, pw); err != nil {
		t.Fatal(err)
	}
	a, err := s.CheckPasswordOf("alice", pw, here)
	if err != nil || a.MFA {
		t.Fatalf("%+v %v: a new account has no second factor yet", a, err)
	}
	if err := s.CheckCode("alice", "123456", here); err == nil {
		t.Fatal("a code was accepted before enrolment")
	}
	secret := enrol(t, s, "alice", *now)
	*now = now.Add(2 * totp.Period)
	if a, err = s.CheckPasswordOf("alice", pw, here); err != nil || !a.MFA {
		t.Fatalf("%+v %v", a, err)
	}
	code := totp.Code(secret, totp.Step(*now))
	if err := s.CheckCode("alice", code, here); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckCode("alice", code, here); !errors.Is(err, ErrLogin) {
		t.Fatalf("a code was accepted twice: %v", err)
	}
	// Nothing in the file is the password.
	for _, f := range []string{path, path + "-wal"} {
		if b, _ := os.ReadFile(f); bytes.Contains(b, []byte(pw)) {
			t.Fatalf("the password is in %s", f)
		}
	}
}

func TestWrongNameAndWrongPasswordLookTheSame(t *testing.T) {
	s, _, _ := open(t)
	_ = s.Create("alice", RoleAdmin, pw)
	_, e1 := s.CheckPasswordOf("alice", "wrong password here", here)
	_, e2 := s.CheckPasswordOf("nobody", pw, here)
	if !errors.Is(e1, ErrLogin) || !errors.Is(e2, ErrLogin) || e1.Error() != e2.Error() {
		t.Fatalf("%v / %v", e1, e2)
	}
}

func TestLockout(t *testing.T) {
	s, now, _ := open(t)
	_ = s.Create("alice", RoleAdmin, pw)
	for i := 0; i < MaxFailures; i++ {
		if _, err := s.CheckPasswordOf("alice", "wrong password here", here); !errors.Is(err, ErrLogin) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	// Even the right password is not checked now, from there.
	if _, err := s.CheckPasswordOf("alice", pw, here); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v", err)
	}
	*now = now.Add(LockoutPeriod + time.Second)
	if _, err := s.CheckPasswordOf("alice", pw, here); err != nil {
		t.Fatalf("still refused after the lockout period: %v", err)
	}
	// Wrong codes count as well.
	secret := enrol(t, s, "alice", *now)
	_ = secret
	for i := 0; i < MaxFailures; i++ {
		_ = s.CheckCode("alice", "000000", here)
	}
	if _, err := s.CheckPasswordOf("alice", pw, here); !errors.Is(err, ErrLocked) {
		t.Fatalf("wrong codes do not count: %v", err)
	}
	// A new password from an administrator ends it.
	if err := s.SetPassword("alice", "another long password"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckPasswordOf("alice", "another long password", here); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckPasswordOf("alice", pw, here); !errors.Is(err, ErrLogin) {
		t.Fatal("the old password still works")
	}
}

// Guesses sent at the same moment are each counted before they are
// checked: no more than MaxFailures of them are ever checked (D293).
func TestParallelGuessesAreCounted(t *testing.T) {
	s, _, _ := open(t)
	_ = s.Create("alice", RoleAdmin, pw)
	const n = 4 * MaxFailures
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.CheckPasswordOf("alice", "wrong password here", here)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	checked := 0
	for err := range errs {
		if errors.Is(err, ErrLogin) {
			checked++
		}
	}
	if checked > MaxFailures {
		t.Fatalf("%d guesses were checked; at most %d may be", checked, MaxFailures)
	}
	if err := s.Refused("alice", here); !errors.Is(err, ErrLocked) {
		t.Fatalf("logins from there go on: %v", err)
	}
}

// A right password does not count as a failure, and does not clear the
// ones there are: only the second factor does.
func TestARightPasswordLeavesTheCount(t *testing.T) {
	s, now, _ := open(t)
	_ = s.Create("alice", RoleAdmin, pw)
	secret := enrol(t, s, "alice", *now)
	_, _ = s.CheckPasswordOf("alice", "wrong password here", here)
	for i := 0; i < 3; i++ {
		if _, err := s.CheckPasswordOf("alice", pw, here); err != nil {
			t.Fatal(err)
		}
	}
	// Four more make five.
	for i := 0; i < MaxFailures-2; i++ {
		_, _ = s.CheckPasswordOf("alice", "wrong password here", here)
	}
	if err := s.Refused("alice", here); err != nil {
		t.Fatalf("after %d failures: %v", MaxFailures-1, err)
	}
	*now = now.Add(2 * totp.Period)
	if err := s.CheckCode("alice", totp.Code(secret, totp.Step(*now)), here); err != nil {
		t.Fatal(err)
	}
	if _, _ = s.CheckPasswordOf("alice", "wrong password here", here); s.Refused("alice", here) != nil {
		t.Fatal("the failures of before a full login still count")
	}
}

// After the lockout period, the right password and code log in again.
func TestLoginAfterTheLockExpires(t *testing.T) {
	s, now, _ := open(t)
	_ = s.Create("alice", RoleAdmin, pw)
	secret := enrol(t, s, "alice", *now)
	for i := 0; i < MaxFailures; i++ {
		_, _ = s.CheckPasswordOf("alice", "wrong password here", here)
	}
	*now = now.Add(LockoutPeriod + time.Minute)
	if _, err := s.CheckPasswordOf("alice", pw, here); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckCode("alice", totp.Code(secret, totp.Step(*now)), here); err != nil {
		t.Fatalf("the right code after the lock expired: %v", err)
	}
}

func TestRules(t *testing.T) {
	s, _, _ := open(t)
	if err := s.Create("alice", RoleSuperuser, "short"); err == nil {
		t.Fatal("a short password was accepted")
	}
	for _, bad := range []string{"", "Alice", "1alice", "a b", "root;rm"} {
		if err := s.Create(bad, RoleAdmin, pw); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
	if err := s.Create("alice", "god", pw); err == nil {
		t.Fatal("an unknown role was accepted")
	}
	if err := s.Create("alice", RoleSuperuser, pw); err != nil {
		t.Fatal(err)
	}
	if err := s.Create("alice", RoleAdmin, pw); !errors.Is(err, ErrExists) {
		t.Fatalf("err = %v", err)
	}
	// The last superuser stays.
	if err := s.Delete("alice"); !errors.Is(err, ErrLast) {
		t.Fatalf("err = %v", err)
	}
	_ = s.Create("bob", RoleSuperuser, pw)
	if err := s.Delete("alice"); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.List(); len(l) != 1 || l[0].Name != "bob" {
		t.Fatalf("%+v", l)
	}
	if err := s.Delete("nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestResetMFA(t *testing.T) {
	s, now, _ := open(t)
	_ = s.Create("alice", RoleAdmin, pw)
	enrol(t, s, "alice", *now)
	if err := s.ResetMFA("alice"); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Get("alice"); a.MFA {
		t.Fatal("the second factor is still in force")
	}
}

// A second enrolment that is never confirmed must not lock the admin out of
// the factor already in force... it replaces it only when confirmed. Here
// the store's rule is simpler and stricter: starting an enrolment puts the
// account back to "no second factor", so it is only offered to a session
// that has just proved the password and has no factor in force.
func TestEnrolmentNeedsConfirmation(t *testing.T) {
	s, now, _ := open(t)
	_ = s.Create("alice", RoleAdmin, pw)
	secret, _ := s.StartEnrolment("alice")
	if a, _ := s.Get("alice"); a.MFA {
		t.Fatal("in force before it was confirmed")
	}
	if err := s.ConfirmEnrolment("alice", "000000", here, secret); err == nil && totp.Code(secret, totp.Step(*now)) != "000000" {
		t.Fatal("a wrong code confirmed the enrolment")
	}
	if err := s.ConfirmEnrolment("alice", totp.Code(secret, totp.Step(*now)), here, secret); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Get("alice"); !a.MFA {
		t.Fatal("not in force after confirmation")
	}
}

func TestTheOtherMembersAccountsReplaceTheseOnes(t *testing.T) {
	open := func() *Store {
		s, err := Open(filepath.Join(t.TempDir(), "accounts.db"))
		if err != nil {
			t.Fatal(err)
		}
		s.Iterations = 1000
		t.Cleanup(func() { s.Close() })
		return s
	}
	a, b := open(), open()
	for _, n := range []string{"alice", "bob"} {
		if err := a.Create(n, RoleSuperuser, "correct horse battery"); err != nil {
			t.Fatal(err)
		}
	}
	_ = a.SetRole("bob", RoleOperator)
	if _, err := a.StartEnrolment("alice"); err != nil {
		t.Fatal(err)
	}
	_ = b.Create("bob", RoleSuperuser, "another long password")
	_ = b.Create("carol", RoleAdmin, "another long password")
	// A failed login on this member is this member's own.
	_, _ = b.CheckPasswordOf("bob", "wrong", here)
	data, n, err := a.Export()
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	if again, _, _ := a.Export(); string(again) != string(data) {
		t.Fatal("the same accounts are not the same bytes")
	}
	changed, err := b.Import(data)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(changed, ",") != "bob,carol" {
		t.Errorf("accounts whose sessions end: %v", changed)
	}
	// The two now hold the same, and the passwords of gateway 1 work here.
	if got, _, _ := b.Export(); string(got) != string(data) {
		t.Fatalf("after the import:\n%s\n%s", got, data)
	}
	if acc, err := b.CheckPasswordOf("alice", "correct horse battery", here); err != nil || acc.Role != RoleSuperuser {
		t.Fatalf("%+v %v", acc, err)
	}
	if acc, err := b.CheckPasswordOf("bob", "correct horse battery", here); err != nil || acc.Role != RoleOperator || acc.Failures != 0 {
		t.Fatalf("%+v %v", acc, err)
	}
	if _, err := b.Get("carol"); !errors.Is(err, ErrNotFound) {
		t.Error("an account the other member does not have is still there")
	}
	// Taking the same again changes nothing and ends no session.
	if changed, err := b.Import(data); err != nil || len(changed) != 0 {
		t.Errorf("%v %v", changed, err)
	}
	// The colour theme an admin chose goes with the account (D233), and a
	// theme alone logs nobody out: the account is not "changed".
	if err := a.SetTheme("alice", "forest"); err != nil {
		t.Fatal(err)
	}
	themed, _, _ := a.Export()
	if !strings.Contains(string(themed), `"theme":"forest"`) || strings.Count(string(themed), `"theme"`) != 1 {
		t.Errorf("the export: %s", themed)
	}
	if changed, err := b.Import(themed); err != nil || len(changed) != 0 || b.Theme("alice") != "forest" || b.Theme("bob") != "" {
		t.Errorf("a theme: %v %v %q", changed, err, b.Theme("alice"))
	}
	if _, err := b.Import([]byte(strings.Replace(string(themed), `"theme":"forest"`, `"theme":"neon"`, 1))); err == nil {
		t.Error("an unknown theme was taken")
	}
	if _, err := b.Import(data); err != nil {
		t.Fatal(err)
	}
	// What is refused, and leaves the accounts as they were.
	for name, bad := range map[string]string{
		"no superuser": strings.ReplaceAll(string(data), `"superuser"`, `"admin"`),
		"a bad role":   strings.ReplaceAll(string(data), `"operator"`, `"root"`),
		"a bad name":   strings.ReplaceAll(string(data), `"bob"`, `"Bob; DROP"`),
		"twice":        strings.ReplaceAll(string(data), `"bob"`, `"alice"`),
		"not a list":   `{"name":"x"}`,
		"other fields": strings.Replace(string(data), `"name"`, `"failures":0,"name"`, 1),
	} {
		if _, err := b.Import([]byte(bad)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if got, _, _ := b.Export(); string(got) != string(data) {
		t.Error("a refused import changed the accounts")
	}
	// No accounts at all: an empty list, and it is not taken either.
	if data, n, _ := open().Export(); string(data) != "[]" || n != 0 {
		t.Errorf("%s", data)
	}
}

// The colour theme of an account (D219) is kept with it, is one of the
// known ones, and is not part of what the cluster shares.
func TestTheme(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "accounts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.Iterations = 1000
	if err := s.Create("alice", RoleSuperuser, "a long password 1"); err != nil {
		t.Fatal(err)
	}
	if s.Theme("alice") != "" {
		t.Error("a new account has a theme")
	}
	before, _, _ := s.Export()
	if err := s.SetTheme("alice", "dusk"); err != nil || s.Theme("alice") != "dusk" {
		t.Errorf("set: %v, now %q", err, s.Theme("alice"))
	}
	if s.SetTheme("alice", "neon") == nil || s.SetTheme("nobody", "dusk") == nil {
		t.Error("an unknown theme, or one for no account, passed")
	}
	// The theme is in what the cluster shares (D233), so the other
	// member's accounts, taken in, bring theirs.
	after, _, _ := s.Export()
	if string(after) == string(before) || !strings.Contains(string(after), `"theme":"dusk"`) {
		t.Error("the theme is not in what the cluster shares")
	}
	if _, err := s.Import(before); err != nil || s.Theme("alice") != "" {
		t.Errorf("after an import without a theme: %v, theme %q", err, s.Theme("alice"))
	}
	if changed, err := s.Import(after); err != nil || len(changed) != 0 || s.Theme("alice") != "dusk" {
		t.Errorf("after an import with a theme: %v %v, theme %q", changed, err, s.Theme("alice"))
	}
}

// An admin a directory knows (D279): an account without a password, whose
// role is the directory's; the gateway's own accounts stay the way in.
func TestAccountsOfADirectory(t *testing.T) {
	s, _, _ := open(t)
	if err := s.Create("alice", RoleSuperuser, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	a, err := s.External("dora", RoleAdmin, SourceLDAP)
	if err != nil || a.Source != SourceLDAP || a.Role != RoleAdmin || a.MFA {
		t.Fatalf("%+v %v", a, err)
	}
	// The next login with another role: the same account, the new role.
	if a, err = s.External("dora", RoleSuperuser, SourceLDAP); err != nil || a.Role != RoleSuperuser {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := s.External("alice", RoleAdmin, SourceLDAP); !errors.Is(err, ErrExists) {
		t.Fatalf("a local account became a directory's: %v", err)
	}
	for _, guess := range []string{"", "correct horse battery"} {
		if _, err := s.CheckPasswordOf("dora", guess, here); !errors.Is(err, ErrLogin) {
			t.Fatalf("%q: %v", guess, err)
		}
	}
	if err := s.SetPassword("dora", "correct horse battery"); !errors.Is(err, ErrExternal) {
		t.Fatal(err)
	}
	if err := s.SetRole("dora", RoleReadOnly); !errors.Is(err, ErrExternal) {
		t.Fatal(err)
	}
	// A superuser of the directory is not the superuser that must remain.
	if err := s.Delete("alice"); !errors.Is(err, ErrLast) {
		t.Fatalf("the last superuser of the gateway's own was removed: %v", err)
	}
	// The other member takes the account as it is.
	data, n, err := s.Export()
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
	other, _, _ := open(t)
	if _, err := other.Import(data); err != nil {
		t.Fatal(err)
	}
	if b, err := other.Get("dora"); err != nil || b.Source != SourceLDAP || b.Role != RoleSuperuser {
		t.Fatalf("%+v %v", b, err)
	}
	if err := s.Delete("dora"); err != nil {
		t.Fatal(err)
	}
}

// Single sign-on is gone (D299): its admins' accounts are deleted when the
// store opens, and left out when the other member, of an earlier release,
// still has them.
func TestAccountsOfSingleSignOnAreGone(t *testing.T) {
	s, _, path := open(t)
	if err := s.Create("alice", RoleSuperuser, pw); err != nil {
		t.Fatal(err)
	}
	if _, err := s.External("sam@lab.test", RoleSuperuser, sourceRetired); err != nil {
		t.Fatal(err)
	}
	if _, err := s.External("tina", RoleSuperuser, SourceTACACS); err != nil {
		t.Fatal(err)
	}
	// What an earlier member would send.
	data, n, err := s.Export()
	if err != nil || n != 3 {
		t.Fatalf("%d %v", n, err)
	}
	s.Close()
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if _, err := again.Get("sam@lab.test"); err == nil {
		t.Error("the account of single sign-on is still there")
	}
	if a, err := again.Get("tina"); err != nil || a.Source != SourceTACACS {
		t.Errorf("the TACACS+ account: %+v %v", a, err)
	}
	if _, err := again.Import(data); err != nil {
		t.Fatalf("the accounts of an earlier member are refused: %v", err)
	}
	if _, err := again.Get("sam@lab.test"); err == nil {
		t.Error("the account of single sign-on came back from the other member")
	}
}
