// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A removed instance's table loses what the product put there, and only
// that (D343): its own routes and the isolation routes; the routing
// daemon's are its own to take away.
func TestProductRoutes(t *testing.T) {
	_, dst, _ := net.ParseCIDR("10.99.0.0/24")
	routes := []netlink.Route{
		{Table: 10002, Type: unix.RTN_UNREACHABLE, Priority: isolateMetric},                      // isolation
		{Table: 10002, Dst: dst, Protocol: routeProtocol},                                        // SyncRoutes
		{Table: 10002, Dst: dst, Protocol: 196},                                                  // FRR's static
		{Table: 10002, Dst: dst, Protocol: 186},                                                  // FRR's BGP
		{Table: 10002, Type: unix.RTN_UNREACHABLE, Priority: 20, Protocol: 196},                  // an admin's
		{Table: 10002, Type: unix.RTN_BLACKHOLE, Dst: dst, Protocol: routeProtocol, Priority: 5}, // a discard route
	}
	got := productRoutes(routes)
	if len(got) != 3 || got[0].Priority != isolateMetric || got[1].Protocol != routeProtocol || got[2].Type != unix.RTN_BLACKHOLE {
		t.Errorf("got %+v", got)
	}
}

// A kept device's table is never another instance's (D343): the table
// comes from the name alone, and the ranges do not meet.
func TestTablesAreTheirInstancesOwn(t *testing.T) {
	seen := map[uint32]Instance{}
	add := func(in Instance) {
		name, table := deviceOf(in)
		if o, dup := seen[table]; dup {
			t.Fatalf("table %d of %s and %s", table, name, o.Label())
		}
		seen[table] = in
		if back, ok := instanceOf(name, table); !ok || back != in {
			t.Fatalf("%s: %v %v", name, back, ok)
		}
	}
	add(Instance{Kind: Hold})
	for n := 1; n <= MaxOutside; n++ {
		add(Instance{Kind: Outside, Number: n})
	}
	for n := 1; n <= 100000; n++ {
		add(Instance{Kind: VPN, Number: n})
	}
	for _, n := range []int{MaxVPN - 1, MaxVPN} {
		add(Instance{Kind: VPN, Number: n})
	}
}
