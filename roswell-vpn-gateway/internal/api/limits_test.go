// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
)

// One source that tries a few passwords on many names is locked out,
// although no account reaches its own lockout (M4, D296).
func TestASourceThatSpraysNamesIsLockedOut(t *testing.T) {
	e := setup(t)
	e.create("alice", "superuser")
	from := "198.51.100.7"
	for i := 0; i < SourceFailures; i++ {
		code, _ := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": fmt.Sprintf("n%d", i), "password": "wrong-password", "from": from})
		if code != http.StatusUnauthorized {
			t.Fatalf("guess %d: %d", i+1, code)
		}
	}
	// The right password of a real account, from there: refused.
	if code, _ := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "alice", "password": pw, "from": from}); code != http.StatusUnauthorized {
		t.Fatalf("a locked-out source logged in: %d", code)
	}
	// Another address is another source.
	if code, _ := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "alice", "password": pw, "from": "198.51.100.8"}); code != http.StatusOK {
		t.Fatalf("another source was refused: %d", code)
	}
	// Root on the gateway is never counted.
	if code, _ := e.call(0, "POST", "/api/v1/login", "", map[string]string{"name": "alice", "password": pw, "from": from}); code != http.StatusOK {
		t.Fatalf("root was refused: %d", code)
	}
	e.now = e.now.Add(SourcePeriod)
	if code, _ := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "alice", "password": pw, "from": from}); code != http.StatusOK {
		t.Fatalf("still locked out after %s: %d", SourcePeriod, code)
	}
}

// asMany is how many times one address's limit a whole IPv6 /64 has.
const asMany = 10

// F44 (D363): one host of an IPv6 network that tries passwords does not use
// up what its neighbours are allowed; a whole /64 is refused after ten times
// as many, as one site has all its addresses.
func TestANeighbourInTheSame64IsNotLockedOut(t *testing.T) {
	e := setup(t)
	e.create("alice", "superuser")
	for i := 0; i < 2*SourceFailures; i++ { // of anybody's name
		loginFrom(e, "2001:db8:7:8::bad", fmt.Sprint("n", i), "wrong-password")
	}
	for i := 0; i < 2*accounts.MaxFailures; i++ { // of alice's
		loginFrom(e, "2001:db8:7:8::bad1", "alice", "wrong-password")
	}
	for from, want := range map[string]int{"2001:db8:7:8::bad": 401, "2001:db8:7:8::bad1": 401, "2001:db8:7:8::7": 200} {
		if code, out := loginFrom(e, from, "alice", pw); code != want {
			t.Errorf("alice from %s: %d %v", from, code, out)
		}
	}
	// New addresses for each try: together they are refused.
	for i := 0; i < asMany*SourceFailures; i++ {
		loginFrom(e, fmt.Sprintf("2001:db8:7:9::%x", i+1), fmt.Sprint("m", i), "wrong-password")
	}
	if code, _ := loginFrom(e, "2001:db8:7:9:abcd::1", "alice", pw); code != http.StatusUnauthorized {
		t.Errorf("a /64 that failed %d times goes on", asMany*SourceFailures)
	}
	if code, out := loginFrom(e, "2001:db8:7:8::7", "alice", pw); code != 200 {
		t.Errorf("another network: %d %v", code, out)
	}
}

// The same for one name that has an account, and one that has none.
func TestGuessesAtOneNameFromA64AreBounded(t *testing.T) {
	e, d := withDirectory(t, false)
	for _, name := range []string{"dora", "oscar"} {
		asked := 0
		for i := 0; i < 2000; i++ {
			d.asked = nil
			loginFrom(e, fmt.Sprintf("2001:db8:7:8::%x", i+1), name, "guess")
			if len(d.asked) == 1 && d.asked[0] == name {
				asked++
			}
		}
		if asked > asMany*accounts.MaxFailures {
			t.Errorf("%s: %d guesses of one /64 were checked", name, asked)
		}
	}
}

// A flood of logins waits for a turn at the password hash, and is told
// the gateway is busy when none comes.
func TestLoginsWaitForATurnAtTheHash(t *testing.T) {
	e := setup(t)
	e.create("alice", "superuser")
	defer func(d time.Duration) { hashWait = d }(hashWait)
	hashWait = 10 * time.Millisecond
	h := e.s.limits().hashing
	for len(h) < cap(h) {
		h <- struct{}{}
	}
	if code, out := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "alice", "password": pw, "from": "198.51.100.7"}); code != http.StatusServiceUnavailable || out["error"] != "busy" {
		t.Fatalf("no turn free: %d %v", code, out)
	}
	<-h
	if code, _ := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "alice", "password": pw, "from": "198.51.100.7"}); code != http.StatusOK {
		t.Fatalf("a turn free: %d", code)
	}
}

// Where somebody logged in from lately, only failures from there count
// (D364): a host that has many addresses of the same IPv6 network shuts
// nobody out there, whatever names it tries.
func TestAKnownAddressAmongNeighboursThatGuess(t *testing.T) {
	e, _ := withDirectory(t, false)
	e.create("alice", "superuser")
	const alice, dora, stranger = "2001:db8:7:8::7", "2001:db8:7:8::9", "2001:db8:7:8::a"
	e.s.Accounts.LoginDone("alice", alice)
	if code, _ := loginFrom(e, dora, "dora", dirPW); code != 200 {
		t.Fatal("dora's first login")
	}
	for i := 0; i < 2*asMany*SourceFailures; i++ {
		loginFrom(e, fmt.Sprintf("2001:db8:7:8:bad::%x", i+1), []string{"alice", "dora", fmt.Sprint("n", i)}[i%3], "wrong-password")
	}
	if code, out := loginFrom(e, alice, "alice", pw); code != 200 {
		t.Errorf("alice, from her own address: %d %v", code, out)
	}
	if code, out := loginFrom(e, dora, "dora", dirPW); code != 200 {
		t.Errorf("dora, from her own address: %d %v", code, out)
	}
	if code, _ := loginFrom(e, stranger, "alice", pw); code != http.StatusUnauthorized {
		t.Errorf("a new address of that network: %d", code)
	}
	// The web server says that the whole network tries too often: that is for
	// the new addresses of it alone.
	for from, want := range map[string]int{alice: 200, "2001:db8:9::1": http.StatusTooManyRequests} {
		if code, out := e.call(webUID, "POST", "/api/v1/login", "", map[string]any{"name": "alice", "password": pw, "from": from, "crowded": true}); code != want {
			t.Errorf("from %s, in a crowd: %d %v", from, code, out)
		}
	}
	// Its own failures count, as anybody's.
	for i := 0; i < SourceFailures; i++ {
		loginFrom(e, alice, fmt.Sprint("m", i), "wrong-password")
	}
	if code, _ := loginFrom(e, alice, "alice", pw); code != http.StatusUnauthorized {
		t.Errorf("after %d failures from there: %d", SourceFailures, code)
	}
}

// A flood of guesses that takes every turn at the password hash leaves one
// for those who logged in from where they are, and for sudo (D364).
func TestAFloodLeavesATurnAtTheHash(t *testing.T) {
	e := setup(t)
	e.create("alice", "superuser")
	e.s.Accounts.LoginDone("alice", "198.51.100.7")
	defer func(d time.Duration) { hashWait = d }(hashWait)
	hashWait = 10 * time.Millisecond
	for h := e.s.limits().hashing; len(h) < cap(h); {
		h <- struct{}{}
	}
	if code, _ := loginFrom(e, "198.51.100.8", "alice", pw); code != http.StatusServiceUnavailable {
		t.Errorf("a new address: %d", code)
	}
	if code, out := loginFrom(e, "198.51.100.7", "alice", pw); code != 200 {
		t.Errorf("a known one: %d %v", code, out)
	}
	if _, out := e.call(0, "POST", "/local/v1/ssh", "", map[string]string{"step": "password", "service": "sudo", "name": "alice", "password": pw}); out["result"] != "ok" {
		t.Errorf("sudo: %v", out)
	}
}
