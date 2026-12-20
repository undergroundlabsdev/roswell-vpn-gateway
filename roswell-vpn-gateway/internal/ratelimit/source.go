// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package ratelimit

import (
	"net/netip"
	"time"
)

// Who is counted (D296, D363). An address is counted by itself. Whoever has
// one IPv6 address has the whole /64 it is in, so the addresses of a /64 are
// counted together too, and refused together after NetworkFactor times as
// many: on a management network the admins' workstations are in the same /64
// as everything else there, and one host that tries passwords must not use
// up what the others are allowed. The count of the /64 is for addresses nobody
// knows anything of: one that somebody logged in from lately is asked about
// alone, or its neighbours could shut it out with addresses enough (D364).

// NetworkFactor is how many times the limit of one address an IPv6 /64 has.
const NetworkFactor = 10

// Source is the key of a client address: the address itself, without a
// zone. Anything else is "?".
func Source(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return "?"
	}
	return a.Unmap().WithZone("").String()
}

// Network is the /64 an IPv6 address is in, the smallest network a site is
// given; "" for anything else.
func Network(source string) string {
	a, err := netip.ParseAddr(source)
	if err != nil || !a.Is6() || a.IsLoopback() {
		return ""
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// Windows is a Window for each source, and a wider one for each network.
type Windows struct{ one, net Window }

// NewWindows allows a source max events in any period of per.
func NewWindows(max int, per time.Duration) *Windows {
	return &Windows{one: Window{Max: max, Per: per}, net: Window{Max: max * NetworkFactor, Per: per}}
}

// Allow records an event of a source and reports whether it is within the
// source's own limit.
func (w *Windows) Allow(source string, now time.Time) bool { return w.one.Allow(source, now) }

// AllowNetwork does the same for the network the source is in.
func (w *Windows) AllowNetwork(source string, now time.Time) bool {
	n := Network(source)
	return n == "" || w.net.Allow(n, now)
}

// BySource is a Lockout for each source, and a wider one for each network.
// What is counted for a source is kept under a prefix, such as a name. alone
// leaves the network out: what its other addresses do is nothing to the
// source, nor the other way round.
type BySource struct{ one, net Lockout }

// NewBySource locks a source out for period after max failures in a row.
func NewBySource(max int, period time.Duration) *BySource {
	return &BySource{one: Lockout{Max: max, Period: period}, net: Lockout{Max: max * NetworkFactor, Period: period}}
}

// Until is when the lock of a source ends; zero when it is not locked out.
func (l *BySource) Until(prefix, source string, alone bool, now time.Time) time.Time {
	until := l.one.Until(prefix+source, now)
	if n := Network(source); n != "" && !alone {
		if u := l.net.Until(prefix+n, now); u.After(until) {
			return u
		}
	}
	return until
}

// Failed counts a failure of a source.
func (l *BySource) Failed(prefix, source string, alone bool, now time.Time) {
	l.one.Failed(prefix+source, now)
	if n := Network(source); n != "" && !alone {
		l.net.Failed(prefix+n, now)
	}
}

// Try is Lockout's: the failure is counted before the attempt is checked.
func (l *BySource) Try(prefix, source string, alone bool, now time.Time) (undo func(), ok bool) {
	one, ok := l.one.Try(prefix+source, now)
	if !ok {
		return nil, false
	}
	n := Network(source)
	if n == "" || alone {
		return one, true
	}
	net, ok := l.net.Try(prefix+n, now)
	if !ok {
		one()
		return nil, false
	}
	return func() { one(); net() }, true
}

// Forget ends the count of a source, after a success. The count of its
// network is about its neighbours too, and stays.
func (l *BySource) Forget(prefix, source string) { l.one.Forget(prefix + source) }

// ForgetWith ends every count under a prefix.
func (l *BySource) ForgetWith(prefix string) {
	l.one.ForgetWith(prefix)
	l.net.ForgetWith(prefix)
}

// LockedWith lists the sources and networks that are locked out under a
// prefix, and until when.
func (l *BySource) LockedWith(prefix string, now time.Time) map[string]time.Time {
	out := l.one.LockedWith(prefix, now)
	for n, until := range l.net.LockedWith(prefix, now) {
		out[n] = until
	}
	return out
}
