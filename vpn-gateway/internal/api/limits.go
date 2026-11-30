// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"
	"runtime"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/ratelimit"
)

// The limits of a login beside the account's own lockout (M4, D296).
const (
	// SourceFailures failed logins from one source, whatever the names,
	// lock that source out for SourcePeriod: the account lockout alone lets
	// a source try a few passwords on every name there is.
	SourceFailures = 30
	SourcePeriod   = 15 * time.Minute
)

// hashWait is how long a login waits for a turn at the password hash
// before it is told the gateway is busy; tests shorten it.
var hashWait = 5 * time.Second

type loginLimits struct {
	guesses ratelimit.Lockout // names that have no account (D279)
	sources ratelimit.Lockout // sources, by address
	// hashing holds a turn for each password being hashed: a flood of
	// logins costs the gateway at most this many processors at a time.
	hashing chan struct{}
}

func (s *Server) limits() *loginLimits {
	s.limitsOnce.Do(func() {
		n := runtime.NumCPU() / 2
		if n < 1 {
			n = 1
		}
		s.lim = &loginLimits{
			guesses: ratelimit.Lockout{Max: accounts.MaxFailures, Period: accounts.LockoutPeriod},
			sources: ratelimit.Lockout{Max: SourceFailures, Period: SourcePeriod},
			hashing: make(chan struct{}, n),
		}
	})
	return s.lim
}

// sourceKey is what a login from the address from is counted under: the
// address the web server says the browser has (an IPv6 address by its
// /64). Root on the gateway itself is not counted.
func (s *Server) sourceKey(r *http.Request, from string) string {
	if uid, ok := peer(r); ok && uid == 0 {
		return ""
	}
	return ratelimit.Source(from)
}

func (s *Server) sourceLocked(key string) bool {
	return key != "" && s.limits().sources.Locked(key, s.now())
}

func (s *Server) sourceFailed(key string) {
	if key != "" {
		s.limits().sources.Failed(key, s.now())
	}
}

// hashTurn waits for a turn at the password hash; done gives it back.
// Without one in hashWait the login is answered that the gateway is busy.
func (s *Server) hashTurn(w http.ResponseWriter) (done func(), ok bool) {
	h := s.limits().hashing
	t := time.NewTimer(hashWait)
	defer t.Stop()
	select {
	case h <- struct{}{}:
		return func() { <-h }, true
	case <-t.C:
		fail(w, http.StatusServiceUnavailable, "busy", "the gateway has too many logins at once; try again in a moment")
		return nil, false
	}
}
