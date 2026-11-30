// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package ratelimit counts what a source or a name did lately, in a table
// of bounded size (D296). A full table never starts again empty: that
// would hand a fresh allowance to whoever filled it. It forgets first what
// is over, then what was seen longest ago.
package ratelimit

import (
	"net/netip"
	"sync"
	"time"
)

// Window allows Max events per key in any period of Per.
type Window struct {
	Max  int
	Per  time.Duration
	Size int // keys kept at most; 0: 10,000

	mu sync.Mutex
	m  map[string][]time.Time
}

// Allow records an event for key at now and reports whether it is within
// the limit. An event over the limit is not recorded: a source that keeps
// trying is not kept out longer than Per after it stops.
func (w *Window) Allow(key string, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	keep := w.recent(key, now)
	if len(keep) >= w.Max {
		w.m[key] = keep
		return false
	}
	if _, ok := w.m[key]; !ok {
		w.makeRoom(now)
	}
	w.m[key] = append(keep, now)
	return true
}

// Seen reports how many events key had in the last Per.
func (w *Window) Seen(key string, now time.Time) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.recent(key, now))
}

func (w *Window) recent(key string, now time.Time) []time.Time {
	if w.m == nil {
		w.m = map[string][]time.Time{}
	}
	var keep []time.Time
	for _, t := range w.m[key] {
		if now.Sub(t) < w.Per {
			keep = append(keep, t)
		}
	}
	return keep
}

func (w *Window) size() int {
	if w.Size > 0 {
		return w.Size
	}
	return 10000
}

// makeRoom leaves room for one more key.
func (w *Window) makeRoom(now time.Time) {
	if len(w.m) < w.size() {
		return
	}
	var oldest string
	var at time.Time
	for k, ts := range w.m {
		if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= w.Per {
			delete(w.m, k)
			continue
		}
		if last := ts[len(ts)-1]; oldest == "" || last.Before(at) {
			oldest, at = k, last
		}
	}
	if len(w.m) >= w.size() {
		delete(w.m, oldest)
	}
}

// Lockout locks a key out for Period after Max failures in a row (D296).
type Lockout struct {
	Max    int
	Period time.Duration
	Size   int // keys kept at most; 0: 10,000

	mu sync.Mutex
	m  map[string]*lockEntry
}

type lockEntry struct {
	failures int
	until    time.Time // locked until
	last     time.Time // last failure
}

// Locked reports whether key is locked out at now.
func (l *Lockout) Locked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[key]
	return e != nil && now.Before(e.until)
}

// Failed counts a failure of key.
func (l *Lockout) Failed(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*lockEntry{}
	}
	e := l.m[key]
	if e == nil {
		l.makeRoom(now)
		e = &lockEntry{}
		l.m[key] = e
	}
	e.last = now
	if e.failures++; e.failures >= l.Max {
		e.failures, e.until = 0, now.Add(l.Period)
	}
}

// Forget ends the count of key, after a success.
func (l *Lockout) Forget(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, key)
}

func (l *Lockout) size() int {
	if l.Size > 0 {
		return l.Size
	}
	return 10000
}

// makeRoom leaves room for one more key: it forgets the keys that are not
// locked and have had no failure for a Period, then the key not locked
// whose last failure is the oldest. Locked keys go last, the one whose
// lock ends first: filling the table does not unlock a name.
func (l *Lockout) makeRoom(now time.Time) {
	if len(l.m) < l.size() {
		return
	}
	var victim string
	var vLocked bool
	var vAt time.Time
	for k, e := range l.m {
		locked := now.Before(e.until)
		if !locked && now.Sub(e.last) >= l.Period {
			delete(l.m, k)
			continue
		}
		at := e.last
		if locked {
			at = e.until
		}
		if victim == "" || (vLocked && !locked) || (vLocked == locked && at.Before(vAt)) {
			victim, vLocked, vAt = k, locked, at
		}
	}
	if len(l.m) >= l.size() {
		delete(l.m, victim)
	}
}

// Source is the key of a client address: an IPv4 address itself, an IPv6
// address by its /64, the smallest network a site is given, so that one
// site cannot take a new address for each try. Anything else is "?".
func Source(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return "?"
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, _ := a.WithZone("").Prefix(64)
	return p.String()
}
