// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package accounts

import (
	"fmt"
	"net/netip"
	"sort"
	"time"

	"roswell-vpn-gateway/internal/ratelimit"
)

// Failed logins (D361). No account is ever locked for everybody: a host
// that can reach the login page could keep it so, with a wrong password now
// and then. What a failure closes is the way it came by.
//
//   - MaxFailures failures from one source address: logins to this account
//     from there are refused for LockoutPeriod. The addresses of an IPv6
//     /64 are counted together too, and refused together after ten times
//     as many (D363).
//   - Failures from several addresses together make the account wait for
//     addresses it has not logged in from before, for a time that grows
//     while they go on and ends by itself (ratelimit.Hold). One address
//     alone never gets that far.
//   - An address from which the account logged in, with everything that is
//     asked, in the last KnownSourceFor is held up by its own failures and
//     by none elsewhere, its neighbours' in the same /64 included (D364).
//     Nor is the gateway itself: sudo, and the console.
//
// So guessing is bounded: 5 in 15 minutes from an address the account logs
// in from, and over all other addresses together 60 in the first hour and
// 20 an hour after, whatever their number.
//
// The count over all addresses and the addresses logged in from are in the
// store, each member's own; what one address did is in memory.

// KnownSourceFor is how long a successful login speaks for its address;
// maxSources bounds how many are kept for an account.
const (
	KnownSourceFor = 30 * 24 * time.Hour
	maxSources     = 100
)

var (
	// ErrLocked: the login was not checked. ErrHeld is one too.
	ErrLocked = fmt.Errorf("logins to this account from this address are refused for %d minutes after %d failed ones", LockoutPeriod/time.Minute, MaxFailures)
	ErrHeld   = fmt.Errorf("logins to this account from addresses it has not logged in from before wait, after failed ones from several addresses (%w)", errWait)
	errWait   = wait{}
)

type wait struct{}

func (wait) Error() string        { return "the wait ends by itself, after 30 minutes at most" }
func (wait) Is(target error) bool { return target == ErrLocked }

// Refusal is a source address, or an IPv6 /64, from which logins to an
// account are refused, and until when. Address "" is the gateway itself (sudo).
type Refusal struct {
	Address string
	Until   time.Time
}

// local reports whether a source is the gateway itself: whoever is there has
// a session on it already.
func local(source string) bool {
	if source == "" {
		return true
	}
	a, err := netip.ParseAddr(source)
	return err == nil && a.IsLoopback()
}

// known reports whether the account logged in from the source lately.
func (s *Store) known(name, source string) bool {
	if local(source) {
		return true
	}
	var at int64
	now := s.Now()
	if err := s.db.QueryRow(`SELECT at FROM sources WHERE name=? AND source=?`, name, source).Scan(&at); err != nil || at <= now.Add(-KnownSourceFor).Unix() {
		return false
	}
	if at > now.Unix() { // the clock was ahead: 30 days from now (D364)
		_, _ = s.db.Exec(`UPDATE sources SET at=? WHERE at>?`, now.Unix(), now.Unix())
	}
	return true
}

// KnownSource reports whether any account logged in from a source address
// lately: the limits that are not an account's leave such an address to its
// own failures (D364).
func (s *Store) KnownSource(source string) bool {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM sources WHERE source=? AND at>?`, source, s.Now().Add(-KnownSourceFor).Unix()).Scan(&n)
	return err == nil && n > 0
}

// Refused says why a login to the account from a source address is not
// checked now: ErrLocked, ErrHeld, or nil when it is.
func (s *Store) Refused(name, source string) error {
	now, known := s.Now(), s.known(name, source)
	if !s.pairs.Until(name+"\x00", source, known, now).IsZero() {
		return ErrLocked
	}
	if known {
		return nil
	}
	if r, err := s.get(name); err == nil && r.hold.Held(now) {
		return ErrHeld
	}
	return nil
}

// try counts an attempt as a failure before it is checked; undo takes it
// back for one that was right. Attempts sent at the same moment cannot all
// be checked against a count that none of them has raised yet.
func (s *Store) try(name, source string) (undo func(), err error) {
	s.tryMu.Lock()
	defer s.tryMu.Unlock()
	if err := s.Refused(name, source); err != nil {
		return nil, err
	}
	now := time.Unix(s.Now().Unix(), 0) // as the store keeps it
	known := s.known(name, source)
	back, ok := s.pairs.Try(name+"\x00", source, known, now)
	if !ok {
		return nil, ErrLocked
	}
	if known {
		return back, nil
	}
	r, err := s.get(name)
	if err != nil {
		return back, nil
	}
	was := r.hold
	made := was.Failed(now)
	s.setHold(name, made)
	return func() {
		back()
		s.tryMu.Lock()
		defer s.tryMu.Unlock()
		if r, err := s.get(name); err == nil {
			s.setHold(name, r.hold.Undo(was, made))
		}
	}, nil
}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func (s *Store) setHold(name string, h ratelimit.Hold) {
	_, _ = s.db.Exec(`UPDATE accounts SET failures=?, failed_at=?, locked_until=?, holds=? WHERE name=?`, h.Failures, unix(h.Last), unix(h.Until), h.Level, name)
}

// loggedIn is a login that is complete, from a source address: its count is
// over, and failures elsewhere do not hold the account up from there for
// KnownSourceFor. The count over all addresses stays: it is about others.
func (s *Store) loggedIn(name, source string) {
	s.pairs.Forget(name+"\x00", source)
	if local(source) {
		return
	}
	if _, err := netip.ParseAddr(source); err != nil {
		return // an address that is not known is nobody's
	}
	now := s.Now()
	_, _ = s.db.Exec(`INSERT INTO sources (name, source, at) VALUES (?,?,?) ON CONFLICT (name, source) DO UPDATE SET at=excluded.at`, name, source, now.Unix())
	_, _ = s.db.Exec(`DELETE FROM sources WHERE at<=? OR name=? AND source NOT IN (SELECT source FROM sources WHERE name=? ORDER BY at DESC LIMIT ?)`,
		now.Add(-KnownSourceFor).Unix(), name, name, maxSources)
}

// clear ends every refusal of an account: a superuser gave it a new
// password, or its password or second factor came from the other member.
func (s *Store) clear(name string) {
	s.pairs.ForgetWith(name + "\x00")
	s.setHold(name, ratelimit.Hold{})
}

// Refusals lists the source addresses from which logins to an account are
// refused now; Account.Held is for those it has not logged in from.
func (s *Store) Refusals(name string) []Refusal {
	var out []Refusal
	for source, until := range s.pairs.LockedWith(name+"\x00", s.Now()) {
		out = append(out, Refusal{source, until})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}
