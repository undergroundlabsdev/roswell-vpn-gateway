// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/platform"
)

// The VPN Connections that start by themselves are kept up by vgwd (D355),
// not by the IKE daemon alone. The daemon retries without limit only while
// the peer does not answer (keyingtries = 0); an attempt the peer refuses
// (AUTHENTICATION_FAILED, NO_PROPOSAL_CHOSEN: a peer not yet configured)
// ends for good, and a tunnel the peer closes is not started again by the
// daemon (close_action = trap). KeepUp, called every KeepEvery, looks at
// each such VPN Connection's IKE SAs and:
//
//   - starts it when it has none, or has an IKE SA without a CHILD SA, and
//     had none at the look before too (the peer that closed it, or
//     restarted, has had that moment to start it itself); a start that
//     does not bring it up is tried again after 30 seconds, then 1, 2 and
//     4 minutes, then every 5 minutes;
//   - closes an attempt of its own that is still being negotiated (the
//     peer does not answer it) at two looks while another IKE SA of the
//     VPN Connection is up: it would become a second one;
//   - closes a second IKE SA that stays up beside another, which happens
//     when both ends start at the same moment: one without a CHILD SA, of
//     either end; else, of those that carry CHILD SAs, the ones this end
//     started, keeping the one with the lowest initiator SPI, which both
//     ends see alike. An end closes only what it started when the duplicate
//     carries traffic, so a peer that starts again whenever a tunnel is
//     closed (Libreswan's auto=start, earlier releases' close_action =
//     start) gets one more IKE SA of its own at most, never a loop.
const (
	// KeepEvery is how often KeepUp is called.
	KeepEvery = 5 * time.Second
	// keepGrace: a VPN Connection is started once it has been seen down
	// this long, at two looks.
	keepGrace = KeepEvery
)

// keepBackoff is the wait after the n-th start that did not bring the
// tunnel up (n from 1).
func keepBackoff(n int) time.Duration {
	if n < 1 {
		n = 1
	}
	d := 30 * time.Second
	for i := 1; i < n && d < 5*time.Minute; i++ {
		d *= 2
	}
	return min(d, 5*time.Minute)
}

// keepState is what KeepUp remembers of one VPN Connection.
type keepState struct {
	down  time.Time // first seen without a tunnel; zero while it has one
	tries int       // starts since it went down
	next  time.Time // no start before this
	// The IKE SAs seen at the last look: established ones, and its own
	// attempts still being negotiated.
	established map[uint32]bool
	connecting  map[uint32]bool
}

// keeper is the engine's part: which VPN Connections start by themselves,
// by IKE daemon (outside instance label), as the last apply loaded them.
type keeper struct {
	mu     sync.Mutex
	starts map[string][]string
	state  map[string]*keepState
}

// setStarts records what an apply loaded, and forgets what was seen: the
// load starts every VPN Connection that starts by itself.
func (e *Engine) setStarts(starts map[string][]string) {
	e.keep.mu.Lock()
	defer e.keep.mu.Unlock()
	e.keep.starts = starts
	e.keep.state = map[string]*keepState{}
}

// KeepUp looks at the VPN Connections that start by themselves and does
// what the comment above says. say reports each action.
func (e *Engine) KeepUp(ctx context.Context, now time.Time, say func(format string, a ...any)) {
	e.keep.mu.Lock()
	defer e.keep.mu.Unlock()
	labels := make([]string, 0, len(e.keep.starts))
	for l := range e.keep.starts {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	for _, label := range labels {
		out, ok := outsideOfLabel(label)
		if !ok {
			continue
		}
		sas, err := e.P.IKESAs(ctx, out)
		if err != nil {
			// The daemon does not answer: the watchdog's and watchIKE's
			// business, not this.
			continue
		}
		for _, name := range e.keep.starts[label] {
			key := label + "/" + name
			st := e.keep.state[key]
			if st == nil {
				st = &keepState{}
				e.keep.state[key] = st
			}
			var mine []platform.IKESA
			for _, sa := range sas {
				if sa.Name == name {
					mine = append(mine, sa)
				}
			}
			e.keepOne(ctx, out, name, mine, st, now, say)
		}
	}
}

func (e *Engine) keepOne(ctx context.Context, out platform.Instance, name string, sas []platform.IKESA, st *keepState, now time.Time, say func(string, ...any)) {
	var up, connecting []platform.IKESA
	children := 0
	for _, sa := range sas {
		switch sa.State {
		case "ESTABLISHED":
			up = append(up, sa)
			children += sa.Children
		case "CONNECTING":
			if sa.Initiator {
				connecting = append(connecting, sa)
			}
		}
	}
	wasUp, wasConnecting := st.established, st.connecting
	st.established, st.connecting = map[uint32]bool{}, map[uint32]bool{}
	for _, sa := range up {
		st.established[sa.ID] = true
	}
	for _, sa := range connecting {
		st.connecting[sa.ID] = true
	}
	closeSA := func(sa platform.IKESA, why string) {
		if _, err := e.P.CloseIKESA(ctx, out, sa.ID, 0); err != nil {
			say("VPN Connection %s: IKE SA #%d could not be closed (%s): %v", name, sa.ID, why, err)
			return
		}
		say("VPN Connection %s: IKE SA #%d closed: %s", name, sa.ID, why)
		delete(st.established, sa.ID)
		delete(st.connecting, sa.ID)
	}

	// An attempt of its own that would make a second IKE SA.
	if len(up) > 0 {
		for _, sa := range connecting {
			if wasConnecting[sa.ID] {
				closeSA(sa, fmt.Sprintf("this gateway's attempt was still being negotiated while IKE SA #%d is up", up[0].ID))
			}
		}
	}

	// Two IKE SAs up, seen at the look before as well.
	var stable []platform.IKESA
	for _, sa := range up {
		if wasUp[sa.ID] {
			stable = append(stable, sa)
		}
	}
	if len(stable) >= 2 {
		// Lowest initiator SPI first: both ends order them alike.
		sort.Slice(stable, func(i, j int) bool { return stable[i].SPI < stable[j].SPI })
		var carry, empty []platform.IKESA
		for _, sa := range stable {
			if sa.Children > 0 {
				carry = append(carry, sa)
			} else {
				empty = append(empty, sa)
			}
		}
		keep := stable[0]
		if len(carry) > 0 {
			keep = carry[0]
		}
		// Those without a CHILD SA carry nothing; closing one makes no
		// peer start again (it restarts only what has CHILD SAs).
		for _, sa := range empty {
			if sa.ID != keep.ID {
				closeSA(sa, fmt.Sprintf("a second IKE SA beside #%d, without a CHILD SA", keep.ID))
			}
		}
		for _, sa := range carry {
			if sa.ID != keep.ID && sa.Initiator {
				closeSA(sa, fmt.Sprintf("a second IKE SA, started by this gateway; both ends keep #%d, the one with the lowest initiator SPI", keep.ID))
			}
		}
	}

	// Down: no IKE SA at all, or no CHILD SA in the ones up.
	down := len(sas) == 0 || len(up) > 0 && children == 0 && len(up) == len(sas)
	if !down {
		if st.tries > 0 && children > 0 {
			say("VPN Connection %s is up again, after %d start(s) by this gateway", name, st.tries)
		}
		st.down, st.tries, st.next = time.Time{}, 0, time.Time{}
		return
	}
	if st.down.IsZero() {
		st.down = now
		return
	}
	if now.Sub(st.down) < keepGrace || now.Before(st.next) {
		return
	}
	what := "has no tunnel"
	if len(up) > 0 {
		what = fmt.Sprintf("has IKE SA #%d without a CHILD SA", up[0].ID)
	}
	st.tries++
	wait := keepBackoff(st.tries)
	st.next = now.Add(wait)
	if err := e.P.InitiateIKE(ctx, out, name); err != nil {
		say("VPN Connection %s %s; starting it failed: %v", name, what, err)
		return
	}
	// Said at each start until the waits reach their longest, then once
	// an hour, so that a peer that refuses for days does not fill the log.
	if st.tries <= 5 || st.tries%12 == 0 {
		say("VPN Connection %s %s: this gateway starts it (start %d; if it does not come up, again in %v)", name, what, st.tries, wait)
	}
}

// keepNames lists the VPN Connections kept up, for the tests.
func (e *Engine) keepNames() map[string][]string {
	e.keep.mu.Lock()
	defer e.keep.mu.Unlock()
	out := map[string][]string{}
	for l, n := range e.keep.starts {
		out[l] = slices.Clone(n)
	}
	return out
}
