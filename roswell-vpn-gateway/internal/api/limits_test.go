// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"fmt"
	"net/http"
	"testing"
	"time"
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
	// Its IPv6 neighbours are one source; another address is not.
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

func TestIPv6SourcesCountByTheir64(t *testing.T) {
	e := setup(t)
	e.create("alice", "superuser")
	for i := 0; i < SourceFailures; i++ {
		e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "x", "password": "wrong-password", "from": fmt.Sprintf("2001:db8:7:8::%x", i+1)})
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "alice", "password": pw, "from": "2001:db8:7:8:abcd::1"}); code != http.StatusUnauthorized {
		t.Fatalf("a new address in the same /64 logged in: %d", code)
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
