// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package accounts

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/ratelimit"
	"roswell-vpn-gateway/internal/totp"
)

const wrong = "wrong password here"

// F4 (D361): a host that guesses, without an account, keeps nobody else
// out, for however long it goes on.
func TestAHostThatGuessesLocksOnlyItself(t *testing.T) {
	s, now, _ := open(t)
	_ = s.Create("alice", RoleSuperuser, pw)
	for hour := 0; hour < 24; hour++ {
		for i := 0; i < 60; i++ {
			_, _ = s.CheckPasswordOf("alice", wrong, here)
			*now = now.Add(time.Minute)
			if _, err := s.CheckPasswordOf("alice", pw, there); err != nil {
				t.Fatalf("after %d hours and %d minutes the right password is refused from another address: %v", hour, i, err)
			}
		}
	}
	for i := 0; i < MaxFailures; i++ {
		_, _ = s.CheckPasswordOf("alice", wrong, here)
	}
	if _, err := s.CheckPasswordOf("alice", pw, here); !errors.Is(err, ErrLocked) || errors.Is(err, ErrHeld) {
		t.Errorf("from the address that guesses: %v", err)
	}
	// sudo on the gateway is none of it.
	if _, err := s.CheckPasswordOf("alice", pw, ""); err != nil {
		t.Errorf("sudo: %v", err)
	}
}

// Guesses from many addresses make the account wait for those it has not
// logged in from, and for no other.
func TestGuessesFromManyAddresses(t *testing.T) {
	s, now, path := open(t)
	_ = s.Create("alice", RoleSuperuser, pw)
	secret := enrol(t, s, "alice", *now) // from here
	flood := func() (checked int) {
		for a := 0; a < 100; a++ {
			for i := 0; i < MaxFailures; i++ {
				if _, err := s.CheckPasswordOf("alice", wrong, fmt.Sprintf("203.0.113.%d", a)); errors.Is(err, ErrLogin) {
					checked++
				}
			}
		}
		return checked
	}
	if n := flood(); n != ratelimit.HoldFailures {
		t.Errorf("%d guesses of 500 were checked, not %d", n, ratelimit.HoldFailures)
	}
	if _, err := s.CheckPasswordOf("alice", pw, there); !errors.Is(err, ErrHeld) || !errors.Is(err, ErrLocked) {
		t.Errorf("from a new address: %v", err)
	}
	if a, _ := s.Get("alice"); a.Held.Sub(*now) != ratelimit.HoldFirst {
		t.Errorf("waits until %v", a.Held)
	}
	for _, from := range []string{here, "", "127.0.0.1"} {
		if _, err := s.CheckPasswordOf("alice", pw, from); err != nil {
			t.Errorf("from %q: %v", from, err)
		}
	}
	// The wait is in the store: a restart does not end it.
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	again.Now = s.Now
	if err := again.Refused("alice", there); !errors.Is(err, ErrHeld) {
		t.Errorf("after a restart: %v", err)
	}
	if err := again.Refused("alice", here); err != nil {
		t.Errorf("the address of before is forgotten: %v", err)
	}
	again.Close()
	// It ends by itself, and grows while the guesses go on.
	*now = now.Add(ratelimit.HoldFirst)
	if _, err := s.CheckPasswordOf("alice", pw, there); err != nil {
		t.Errorf("after the wait: %v", err)
	}
	flood()
	if a, _ := s.Get("alice"); a.Held.Sub(*now) != 2*ratelimit.HoldFirst {
		t.Errorf("the second wait is %v", a.Held.Sub(*now))
	}
	// Known for 30 days from the last login.
	*now = now.Add(KnownSourceFor - time.Hour)
	flood()
	if err := s.CheckCode("alice", totp.Code(secret, totp.Step(*now)), here); err != nil {
		t.Errorf("within 30 days: %v", err)
	}
	*now = now.Add(KnownSourceFor)
	flood()
	if err := s.Refused("alice", here); !errors.Is(err, ErrHeld) {
		t.Errorf("after 30 days without a login: %v", err)
	}
	// A superuser's new password ends every refusal.
	for i := 0; i < MaxFailures; i++ {
		_, _ = s.CheckPasswordOf("alice", wrong, "")
	}
	if len(s.Refusals("alice")) == 0 {
		t.Error("no refusal is listed")
	}
	if err := s.SetPassword("alice", pw); err != nil {
		t.Fatal(err)
	}
	if s.Refused("alice", there) != nil || s.Refused("alice", "") != nil || len(s.Refusals("alice")) != 0 {
		t.Error("still refused after a new password")
	}
}

// Only a login that is complete makes an address known: the password alone
// does not, nor one from an address nobody knows.
func TestWhatMakesAnAddressKnown(t *testing.T) {
	s, now, _ := open(t)
	_ = s.Create("alice", RoleSuperuser, pw)
	enrol(t, s, "alice", *now)
	if _, err := s.CheckPasswordOf("alice", pw, there); err != nil {
		t.Fatal(err)
	}
	s.LoginDone("alice", "?")
	s.LoginDone("alice", "2001:db8:7:8::1")
	for from, want := range map[string]bool{here: true, there: false, "?": false, "2001:db8:7:8::1": true, "": true} {
		if got := s.known("alice", from); got != want {
			t.Errorf("%q known: %v", from, got)
		}
	}
	// Somebody else who gets the name starts anew.
	_ = s.Create("bob", RoleSuperuser, pw)
	if err := s.Delete("alice"); err != nil {
		t.Fatal(err)
	}
	if _ = s.Create("alice", RoleAdmin, pw); s.known("alice", here) {
		t.Error("the address is known for a new account of the same name")
	}
	for i := 0; i < 2*maxSources; i++ {
		*now = now.Add(time.Second)
		s.LoginDone("bob", fmt.Sprintf("10.0.%d.%d", i/200, i%200))
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sources WHERE name='bob'`).Scan(&n); err != nil || n != maxSources || !s.known("bob", "10.0.0.199") {
		t.Errorf("%d addresses are kept, %v", n, err)
	}
}

// A store of 1.11.2 opens, with an account locked as it was then: the lock
// runs out as a wait, and the account works as before.
func TestAStoreOf1112(t *testing.T) {
	path := t.TempDir() + "/accounts.db"
	db, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	for _, q := range []string{schema, `ALTER TABLE accounts ADD COLUMN theme TEXT NOT NULL DEFAULT ''`, `ALTER TABLE accounts ADD COLUMN must_change INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE accounts ADD COLUMN source TEXT NOT NULL DEFAULT ''`, `CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	tool := &Store{}
	salt := make([]byte, saltBytes)
	hash, _ := tool.derive(pw, salt, 1000)
	if _, err := db.Exec(`INSERT INTO accounts (name, role, salt, hash, iterations, failures, locked_until, created) VALUES ('alice','superuser',?,?,1000,5,?,0)`,
		salt, hash, now.Add(10*time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for i := 0; i < 2; i++ { // opened again, it is migrated already
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		s.Now = func() time.Time { return now }
		if err := s.Refused("alice", there); i == 0 && !errors.Is(err, ErrHeld) {
			t.Errorf("%v", err)
		}
		s.Now = func() time.Time { return now.Add(11 * time.Minute) }
		if _, err := s.CheckPasswordOf("alice", pw, there); err != nil {
			t.Errorf("after the lock: %v", err)
		}
		s.Close()
	}
}

// A clock that was ahead, and then set right, keeps nobody out (D364): not
// by a wait, nor by the time step of a code that was used then; and an
// address is known for 30 days from now at most.
func TestAClockThatWasAhead(t *testing.T) {
	s, now, _ := open(t)
	_ = s.Create("alice", RoleSuperuser, pw)
	right := *now
	*now = right.Add(5 * 365 * 24 * time.Hour)
	secret := enrol(t, s, "alice", *now)
	for i := 0; i < ratelimit.HoldFailures; i++ {
		_, _ = s.CheckPasswordOf("alice", wrong, fmt.Sprint("203.0.113.", i))
	}
	for i := 0; i < MaxFailures; i++ {
		_, _ = s.CheckPasswordOf("alice", wrong, "")
	}
	if s.Refused("alice", there) == nil || s.Refused("alice", "") == nil {
		t.Fatal("nothing is refused to begin with")
	}
	*now = right
	if a, _ := s.Get("alice"); !a.Held.IsZero() || a.Failures != 0 {
		t.Errorf("held until %v, %d failures", a.Held, a.Failures)
	}
	for _, from := range []string{there, here, ""} {
		if _, err := s.CheckPasswordOf("alice", pw, from); err != nil {
			t.Errorf("from %q: %v", from, err)
		}
	}
	code := totp.Code(secret, totp.Step(*now))
	if err := s.CheckCode("alice", code, here); err != nil {
		t.Errorf("the second factor: %v", err)
	}
	if err := s.CheckCode("alice", code, here); err == nil {
		t.Error("the same code twice")
	}
	*now = right.Add(5 * 365 * 24 * time.Hour)
	s.LoginDone("alice", there)
	*now = right
	if !s.known("alice", there) {
		t.Error("the address is forgotten")
	}
	if *now = right.Add(KnownSourceFor + time.Hour); s.known("alice", there) {
		t.Error("the address is known for years")
	}
}

// An address the account logged in from is refused for its own failures and
// for nobody else's, those of its IPv6 neighbours included (D364).
func TestAKnownAddressIsHeldUpByItselfAlone(t *testing.T) {
	const home, new = "2001:db8:7:8::7", "2001:db8:7:8::8"
	s, now, _ := open(t)
	_ = s.Create("alice", RoleSuperuser, pw)
	s.LoginDone("alice", home)
	for minute := 0; minute < 60; minute++ {
		for i := 0; i < 20; i++ {
			_, _ = s.CheckPasswordOf("alice", wrong, fmt.Sprintf("2001:db8:7:8:bad::%x", minute*100+i))
		}
		*now = now.Add(time.Minute)
		if _, err := s.CheckPasswordOf("alice", pw, home); err != nil {
			t.Fatalf("after %d minutes of guesses next to it: %v", minute+1, err)
		}
	}
	if s.Refused("alice", new) == nil {
		t.Error("a new address there goes on")
	}
	for i := 0; i < MaxFailures; i++ {
		_, _ = s.CheckPasswordOf("alice", wrong, home)
	}
	if _, err := s.CheckPasswordOf("alice", pw, home); !errors.Is(err, ErrLocked) {
		t.Errorf("after %d failures of its own: %v", MaxFailures, err)
	}
}
