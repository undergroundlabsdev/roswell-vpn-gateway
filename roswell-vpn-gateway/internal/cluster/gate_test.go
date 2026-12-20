// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package cluster

import (
	"fmt"
	"net"
	"testing"
)

func TestAGateHasOnePlaceForEachAddress(t *testing.T) {
	var g Gate
	leave, ok := g.Enter("10.0.0.1")
	if !ok {
		t.Fatal("the first")
	}
	if _, ok := g.Enter("10.0.0.1"); ok {
		t.Error("two at once from one address")
	}
	if _, ok := g.Enter("10.0.0.2"); !ok {
		t.Error("another address waits for the first")
	}
	leave()
	if _, ok := g.Enter("10.0.0.1"); !ok {
		t.Error("after the first left")
	}
	for i := 0; i < 2*maxEnrolling; i++ {
		g.Enter(fmt.Sprint("x", i))
	}
	if len(g.busy) > maxEnrolling {
		t.Errorf("%d at once", len(g.busy))
	}
	for in, want := range map[string]string{"10.0.0.1:5": "10.0.0.1", "[::ffff:10.0.0.1]:5": "10.0.0.1", "[fe80::1%lo]:5": "fe80::1"} {
		a, err := net.ResolveTCPAddr("tcp", in)
		if err != nil {
			t.Fatal(err)
		}
		if got := Host(a); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
