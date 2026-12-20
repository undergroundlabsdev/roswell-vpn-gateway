// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package resolve

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type dns map[string][]string

func (d dns) lookup(_ context.Context, host string, v4 bool) ([]netip.Addr, error) {
	list, ok := d[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	var out []netip.Addr
	for _, s := range list {
		if a := netip.MustParseAddr(s); a.Is4() == v4 {
			out = append(out, a)
		}
	}
	return out, nil
}

func TestRefresh(t *testing.T) {
	dir := t.TempDir()
	d := dns{"vpn.example.com": {"198.51.100.7", "2001:db8::7"}}
	c := Open(dir, d.lookup)
	ctx := context.Background()
	wants := []Want{{"vpn.example.com", true}, {"VPN.example.com.", true}}

	if _, ok := c.Get("vpn.example.com", true); ok {
		t.Fatal("known before any lookup")
	}
	changed, failed := c.Refresh(ctx, wants, Foreground)
	if !changed || len(failed) != 0 {
		t.Fatalf("changed=%v failed=%v", changed, failed)
	}
	if a, _ := c.Get("vpn.example.com", true); a.String() != "198.51.100.7" {
		t.Fatalf("got %v", a)
	}
	if _, ok := c.Get("vpn.example.com", false); ok {
		t.Fatal("the IPv6 address was not asked for")
	}
	// Nothing new: no change, so no daemon is reloaded.
	if changed, _ := c.Refresh(ctx, wants, Foreground); changed {
		t.Fatal("changed without a change")
	}
	// The address moves.
	d["vpn.example.com"] = []string{"198.51.100.99"}
	if changed, _ := c.Refresh(ctx, wants, Foreground); !changed {
		t.Fatal("a new address was not noticed")
	}
	// The name server fails: the last address stays in use.
	delete(d, "vpn.example.com")
	changed, failed = c.Refresh(ctx, wants, Foreground)
	if changed || len(failed) != 1 {
		t.Fatalf("changed=%v failed=%v", changed, failed)
	}
	if a, ok := c.Get("vpn.example.com", true); !ok || a.String() != "198.51.100.99" {
		t.Fatalf("last address lost: %v %v", a, ok)
	}
	// It survives a restart.
	if a, ok := Open(dir, d.lookup).Get("vpn.example.com", true); !ok || a.String() != "198.51.100.99" {
		t.Fatalf("not kept on disk: %v %v", a, ok)
	}
	// A name no longer wanted is forgotten.
	c.Refresh(ctx, nil, Foreground)
	if _, ok := c.Get("vpn.example.com", true); ok {
		t.Fatal("an unused name was kept")
	}
}

func TestSeveralAddressesDoNotFlap(t *testing.T) {
	d := dns{"multi.example.com": {"198.51.100.2", "198.51.100.1"}}
	c := Open(t.TempDir(), d.lookup)
	ctx := context.Background()
	w := []Want{{"multi.example.com", true}}
	c.Refresh(ctx, w, Foreground)
	first, _ := c.Get("multi.example.com", true)
	// The answers come back in another order: the address in use stays.
	d["multi.example.com"] = []string{"198.51.100.1", "198.51.100.2", "198.51.100.0"}
	if changed, _ := c.Refresh(ctx, w, Foreground); changed {
		t.Fatal("the tunnel would move although its address is still valid")
	}
	if a, _ := c.Get("multi.example.com", true); a != first {
		t.Fatalf("moved from %v to %v", first, a)
	}
	// The address in use disappears from the answers: now it moves.
	d["multi.example.com"] = []string{"198.51.100.2"}
	if changed, _ := c.Refresh(ctx, w, Foreground); !changed && first.String() != "198.51.100.2" {
		t.Fatal("did not move off a withdrawn address")
	}
}

func TestNeverResolved(t *testing.T) {
	c := Open(t.TempDir(), dns{}.lookup)
	changed, failed := c.Refresh(context.Background(), []Want{{"nowhere.example.com", true}}, Foreground)
	if changed || len(failed) != 1 {
		t.Fatalf("changed=%v failed=%v", changed, failed)
	}
	if _, ok := c.Get("nowhere.example.com", true); ok {
		t.Fatal("an address was invented")
	}
}
