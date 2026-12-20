// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package ratelimit counts what a source or a name did lately, in a table
// of bounded size (D296). A full table never starts again empty: that
// would hand a fresh allowance to whoever filled it. It forgets first what
// is over, then what was seen longest ago.
package ratelimit

import (
	"slices"
	"strings"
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
		// One of the future is of a clock that was ahead (D364).
		if now.Sub(t) < w.Per && !t.After(now) {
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

	mu  sync.Mutex
	m   map[string]*lockEntry
	seq int // numbers the failures, for undo
}

// lockEntry is what one key did. An attempt that turned out right leaves
// nothing behind: the failures of before are as old as they are (D364).
type lockEntry struct {
	failures []failure // those in a row, the oldest first
	until    time.Time // locked until
}

type failure struct {
	at time.Time
	id int
}

// locked: not for longer than a lock is, which is one that was set while the
// clock was ahead (D364).
func (l *Lockout) locked(e *lockEntry, now time.Time) bool {
	return e != nil && now.Before(e.until) && !e.until.After(now.Add(l.Period))
}

// last is when the last failure was.
func (e *lockEntry) last() (at time.Time) {
	if n := len(e.failures); n > 0 {
		at = e.failures[n-1].at
	}
	return at
}

// Locked reports whether key is locked out at now.
func (l *Lockout) Locked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.locked(l.m[key], now)
}

// Failed counts a failure of key; not one made while it is locked out, which
// was not checked.
func (l *Lockout) Failed(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.locked(l.m[key], now) {
		l.failed(key, now)
	}
}

func (l *Lockout) failed(key string, now time.Time) (id int) {
	if l.m == nil {
		l.m = map[string]*lockEntry{}
	}
	e := l.m[key]
	if e == nil {
		l.makeRoom(now)
		e = &lockEntry{}
		l.m[key] = e
	}
	// A lock that is over cleared the count, and so does a Period without a
	// failure.
	if !e.until.IsZero() || now.Sub(e.last()) >= l.Period {
		e.failures, e.until = nil, time.Time{}
	}
	for i := range e.failures {
		if e.failures[i].at.After(now) {
			e.failures[i].at = now // the clock was ahead
		}
	}
	l.seq++
	if e.failures = append(e.failures, failure{now, l.seq}); len(e.failures) >= l.Max {
		e.until = now.Add(l.Period)
	}
	return l.seq
}

// Try counts a failure of key before the attempt is checked, so that
// attempts made at the same moment are each counted; false when key is
// locked out, and then nothing is counted. undo takes it back for one that
// turns out right, and with it the lock it was counted for.
func (l *Lockout) Try(key string, now time.Time) (undo func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.locked(l.m[key], now) {
		return nil, false
	}
	id := l.failed(key, now)
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		e := l.m[key]
		if e == nil {
			return
		}
		i := slices.IndexFunc(e.failures, func(f failure) bool { return f.id == id })
		if i < 0 {
			return
		}
		if e.failures = slices.Delete(e.failures, i, i+1); len(e.failures) == 0 {
			delete(l.m, key)
		} else if len(e.failures) < l.Max {
			e.until = time.Time{}
		}
	}, true
}

// Until is when the lock of key ends; zero when it is not locked out.
func (l *Lockout) Until(key string, now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.m[key]; l.locked(e, now) {
		return e.until
	}
	return time.Time{}
}

// LockedWith lists the keys with a prefix that are locked out, without it,
// and until when.
func (l *Lockout) LockedWith(prefix string, now time.Time) map[string]time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]time.Time{}
	for k, e := range l.m {
		if rest, ok := strings.CutPrefix(k, prefix); ok && l.locked(e, now) {
			out[rest] = e.until
		}
	}
	return out
}

// ForgetWith ends the counts of every key with a prefix.
func (l *Lockout) ForgetWith(prefix string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k := range l.m {
		if strings.HasPrefix(k, prefix) {
			delete(l.m, k)
		}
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
		locked := l.locked(e, now)
		if !locked && now.Sub(e.last()) >= l.Period {
			delete(l.m, k)
			continue
		}
		at := e.last()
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
