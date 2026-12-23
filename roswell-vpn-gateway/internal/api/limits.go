// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"
	"runtime"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/ratelimit"
)

// The limits of a login beside those of package accounts, which are for an
// account and a source address (M4, D296, D361).
const (
	// SourceFailures failed logins from one source, whatever the names,
	// lock that source out for SourcePeriod: the limit of an account and a
	// source alone lets a source try a few passwords on every name there is.
	SourceFailures = 30
	SourcePeriod   = 15 * time.Minute
)

// hashWait is how long a login waits for a turn at the password hash
// before it is told the gateway is busy; tests shorten it.
var hashWait = 5 * time.Second

type loginLimits struct {
	// Names that have no account (D279), as names that have one: by the
	// name and the source, and by the name over all sources.
	guesses *ratelimit.BySource
	held    ratelimit.Holds
	guessMu sync.Mutex // both are asked and counted as one step
	sources *ratelimit.BySource
	// hashing holds a turn for each password being hashed: a flood of
	// logins costs the gateway at most this many processors at a time.
	hashing chan struct{}
	// spare is one turn more that such a flood cannot take: for an address
	// somebody logged in from lately, and for the gateway itself (D364).
	spare chan struct{}
}

func (s *Server) limits() *loginLimits {
	s.limitsOnce.Do(func() {
		n := runtime.NumCPU() / 2
		if n < 1 {
			n = 1
		}
		s.lim = &loginLimits{
			guesses: ratelimit.NewBySource(accounts.MaxFailures, accounts.LockoutPeriod),
			sources: ratelimit.NewBySource(SourceFailures, SourcePeriod),
			hashing: make(chan struct{}, n),
			spare:   make(chan struct{}, 1),
		}
	})
	return s.lim
}

// sourceKey is what a login from the address from is counted under: the
// address the web server says the browser has. The addresses of an IPv6 /64
// are counted together too, up to ten times as many (D363), but for those
// that somebody logged in from lately: they answer for themselves alone
// (D364). Root on the gateway itself is not counted.
func (s *Server) sourceKey(r *http.Request, from string) string {
	if uid, ok := peer(r); ok && uid == 0 {
		return ""
	}
	return ratelimit.Source(from)
}

// sourceTry counts an attempt from a source as a failure before it is
// checked (D363), so that those sent at the same moment are each counted;
// undo takes it back for one that was none. ok is false for a source that
// is locked out.
func (s *Server) sourceTry(key string) (undo func(), ok bool) {
	if key == "" {
		return func() {}, true
	}
	return s.limits().sources.Try("", key, s.Accounts.KnownSource(key), s.now())
}

func (s *Server) sourceFailed(key string) {
	if key != "" {
		s.limits().sources.Failed("", key, s.Accounts.KnownSource(key), s.now())
	}
}

// hashTurn waits for a turn at the password hash; done gives it back.
// Without one in hashWait the request is answered that the gateway is busy.
// Every hash is taken in a turn, those of who is logged in too (D363). key is
// the source, as sourceKey has it.
func (s *Server) hashTurn(w http.ResponseWriter, key string) (done func(), ok bool) {
	h := s.limits().hashing
	var spare chan struct{}
	if key == "" || s.Accounts.KnownSource(key) {
		spare = s.limits().spare
	}
	t := time.NewTimer(hashWait)
	defer t.Stop()
	select {
	case h <- struct{}{}:
		return func() { <-h }, true
	case spare <- struct{}{}:
		return func() { <-spare }, true
	case <-t.C:
		fail(w, http.StatusServiceUnavailable, "busy", "the gateway has too many logins at the same time. Try again in a moment")
		return nil, false
	}
}
