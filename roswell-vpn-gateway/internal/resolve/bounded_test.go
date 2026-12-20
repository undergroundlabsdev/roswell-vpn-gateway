// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package resolve

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// silent is a name server that never answers: it waits until the test
// ends, whatever its context says (D332).
func silent(t *testing.T) (Lookup, *atomic.Int32) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	var calls atomic.Int32
	return func(context.Context, string, bool) ([]netip.Addr, error) {
		calls.Add(1)
		<-stop
		return nil, errors.New("stopped")
	}, &calls
}

// A lookup that never ends is given up after Each, and the names of a
// round all within All, however many there are; the last addresses stay.
func TestLookupIsBounded(t *testing.T) {
	dir := t.TempDir()
	// The address of the last run.
	if err := writeKnown(dir, map[string]string{"vpn.example.com/4": "198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	look, calls := silent(t)
	c := Open(dir, look)
	var wants []Want
	for i := range 3 * Parallel {
		wants = append(wants, Want{Host: fmt.Sprintf("peer%d.example.com", i), V4: true})
	}
	wants = append(wants, Want{Host: "vpn.example.com", V4: true})

	start := time.Now()
	changed, failed := c.Refresh(context.Background(), wants, Bounds{Each: 100 * time.Millisecond, All: 250 * time.Millisecond})
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the round took %v", took)
	}
	if changed || len(failed) != len(wants) {
		t.Fatalf("changed=%v failed=%d of %d", changed, len(failed), len(wants))
	}
	if calls.Load() == 0 {
		t.Fatal("nothing was asked")
	}
	if a, ok := c.Get("vpn.example.com", true); !ok || a.String() != "198.51.100.7" {
		t.Fatalf("the last address was lost: %v %v", a, ok)
	}

	// One name by itself waits Each, not All.
	start = time.Now()
	c.Lookup(context.Background(), wants[:1], Bounds{Each: 50 * time.Millisecond, All: time.Hour})
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Fatalf("one name took %v", took)
	}
}

// writeKnown keeps addresses on disk in dir, as a run before did.
func writeKnown(dir string, m map[string]string) error {
	c := Open(dir, nil)
	var wants []Want
	ans := Answers{}
	for k, v := range m {
		w := Want{Host: k[:len(k)-2], V4: k[len(k)-1] == '4'}
		wants = append(wants, w)
		ans[key(w.Host, w.V4)] = []netip.Addr{netip.MustParseAddr(v)}
	}
	if changed, _ := c.Update(wants, ans); !changed {
		return errors.New("nothing kept")
	}
	return nil
}

// Unknown names the wanted names without an address, once each.
func TestUnknown(t *testing.T) {
	dir := t.TempDir()
	if err := writeKnown(dir, map[string]string{"a.example.com/4": "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	c := Open(dir, nil)
	got := c.Unknown([]Want{{"a.example.com", true}, {"b.example.com", true}, {"B.example.com.", true}, {"a.example.com", false}})
	if fmt.Sprint(got) != "[a.example.com b.example.com]" {
		t.Fatalf("%v", got)
	}
}

// A name a commit added while a round was waiting keeps the address the
// commit found: the round did not ask for it.
func TestUpdateKeepsWhatTheRoundDidNotAsk(t *testing.T) {
	d := dns{"new.example.com": {"192.0.2.9"}, "old.example.com": {"192.0.2.1"}}
	c := Open(t.TempDir(), d.lookup)
	ctx := context.Background()
	old := []Want{{"old.example.com", true}}
	ans := c.Lookup(ctx, old, Foreground)
	// Meanwhile a commit adds the new name.
	both := append(old, Want{"new.example.com", true})
	c.Refresh(ctx, both, Foreground)
	changed, failed := c.Update(both, ans)
	if changed || fmt.Sprint(failed) != "[new.example.com]" {
		t.Fatalf("changed=%v failed=%v", changed, failed)
	}
	if a, ok := c.Get("new.example.com", true); !ok || a.String() != "192.0.2.9" {
		t.Fatalf("the commit's address was lost: %v %v", a, ok)
	}
}

// keeperTest gives a Keeper its lock, its names and a count of applies.
type keeperTest struct {
	mu      sync.Mutex
	wants   []Want
	applied atomic.Int32
	held    atomic.Bool // a lookup found the lock held
}

func (kt *keeperTest) keeper(c *Cache) *Keeper {
	return NewKeeper(c, &kt.mu, func() ([]Want, error) { return kt.wants, nil }, func() { kt.applied.Add(1) })
}

// The Keeper takes a changed address and applies again; an unchanged one
// does not; it never holds the lock while it asks.
func TestKeeperAppliesAChangedAddress(t *testing.T) {
	dir := t.TempDir()
	if err := writeKnown(dir, map[string]string{"vpn.example.com/4": "198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	kt := &keeperTest{wants: []Want{{"vpn.example.com", true}}}
	var answer atomic.Value
	answer.Store("198.51.100.7")
	c := Open(dir, func(context.Context, string, bool) ([]netip.Addr, error) {
		if kt.mu.TryLock() {
			kt.mu.Unlock()
		} else {
			kt.held.Store(true)
		}
		return []netip.Addr{netip.MustParseAddr(answer.Load().(string))}, nil
	})
	k := kt.keeper(c)
	ctx := t.Context()
	if k.Round(ctx) || kt.applied.Load() != 0 {
		t.Fatalf("the same address applied again: %d", kt.applied.Load())
	}
	answer.Store("198.51.100.8")
	if k.Round(ctx) || kt.applied.Load() != 1 {
		t.Fatalf("a changed address was not applied: %d", kt.applied.Load())
	}
	if a, _ := c.Get("vpn.example.com", true); a.String() != "198.51.100.8" {
		t.Fatalf("%v", a)
	}
	if kt.held.Load() {
		t.Fatal("the lock was held during a lookup")
	}
}

// A name server that does not answer holds nobody up: the lock is free
// while the Keeper waits, and the round ends within its bounds.
func TestKeeperHoldsNothingWhileItWaits(t *testing.T) {
	look, _ := silent(t)
	kt := &keeperTest{wants: []Want{{"vpn.example.com", true}}}
	k := kt.keeper(Open(t.TempDir(), look))
	k.Bounds = Bounds{Each: 300 * time.Millisecond, All: 300 * time.Millisecond}
	done := make(chan bool)
	go func() { done <- k.Round(t.Context()) }()
	time.Sleep(50 * time.Millisecond)
	if !kt.mu.TryLock() {
		t.Fatal("the lock is held while the name server is asked")
	}
	kt.mu.Unlock()
	select {
	case unresolved := <-done:
		if !unresolved || kt.applied.Load() != 0 {
			t.Fatalf("unresolved=%v applied=%d", unresolved, kt.applied.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the round did not end")
	}
}

// Run makes its first round at once (a start applied the kept addresses
// without asking), retries a name without an answer after Retry, and
// makes a round when asked to.
func TestKeeperRun(t *testing.T) {
	var asked atomic.Int32
	var fail atomic.Bool
	fail.Store(true)
	c := Open(t.TempDir(), func(context.Context, string, bool) ([]netip.Addr, error) {
		asked.Add(1)
		if fail.Load() {
			return nil, errors.New("no name server")
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.5")}, nil
	})
	kt := &keeperTest{wants: []Want{{"vpn.example.com", true}}}
	k := kt.keeper(c)
	k.Every, k.Retry = time.Hour, 100*time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go k.Run(ctx)
	waitFor(t, "the first round", func() bool { return asked.Load() >= 1 })
	waitFor(t, "a retry", func() bool { return asked.Load() >= 2 })
	fail.Store(false)
	waitFor(t, "the apply once the name resolves", func() bool { return kt.applied.Load() == 1 })
	// Resolved: the next round is an hour away, unless asked for.
	n := asked.Load()
	time.Sleep(300 * time.Millisecond)
	if asked.Load() != n {
		t.Fatal("retried although every name resolved")
	}
	k.Soon()
	waitFor(t, "the round asked for", func() bool { return asked.Load() > n })
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("no %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
