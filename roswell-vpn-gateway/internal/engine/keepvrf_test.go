// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"slices"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
)

// A Virtual Router that leaves the configuration loses its device again
// (D347): the FRR the product requires no longer crashes when a VRF's
// device goes, so releases 1.9.2 to 1.10.0's keeping of it until the next
// boot (D343) is over. A device such a release kept is deleted by the
// next commit, or taken again when its Virtual Router comes back.
func TestRemovedVirtualRouterLosesItsDevice(t *testing.T) {
	e, f, _, _, st := setup(t)
	ctx := context.Background()
	parse := func(text string) *config.Config {
		t.Helper()
		c, err := config.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if ps := c.Validate(); len(ps) != 0 {
			t.Fatalf("%v", ps)
		}
		return c
	}
	with := func(vrs ...string) *config.Config {
		text := cfgText
		for _, vr := range vrs {
			text = strings.Replace(text, "virtual_routers:\n",
				"virtual_routers:\n  - name: "+vr+"\n    static_routes:\n      - {destination: 10.99.0.0/24, next_hop: discard}\n", 1)
		}
		return parse(text)
	}
	vr := func(n int) platform.Instance { return platform.Instance{Kind: platform.VPN, Number: n} }
	apply := func(c *config.Config) []string {
		t.Helper()
		before := len(f.Log)
		if _, err := e.Apply(ctx, c, st); err != nil {
			t.Fatal(err)
		}
		return append([]string(nil), f.Log[before:]...)
	}

	apply(with("VR-02"))
	// Its static route is the routing daemon's.
	if !f.Have[vr(2)] || !strings.Contains(f.Routing, "10.99.0.0/24") {
		t.Fatalf("VR-02 not made with its route: have %v, routing %q", f.Have, f.Routing)
	}

	// Removed: its device is deleted.
	log := apply(with())
	if !slices.Contains(log, "remove instance VR-02") {
		t.Errorf("removal: %q", log)
	}
	if f.Have[vr(2)] || f.Kept[vr(2)] || f.RouteSet[vr(2)] != nil || strings.Contains(f.Routing, "VR-02") {
		t.Errorf("after the removal: have %v, kept %v, kernel routes %v, routing %q", f.Have[vr(2)], f.Kept[vr(2)], f.RouteSet[vr(2)], f.Routing)
	}
	if have, _ := f.Instances(ctx); slices.Contains(have, vr(2)) {
		t.Errorf("still listed as an instance: %v", have)
	}
	// Back: a new device.
	if log := apply(with("VR-02")); !slices.Contains(log, "instance VR-02") {
		t.Errorf("VR-02 back: %q", log)
	}

	// An upgraded gateway: the release of before kept VR-03's and VR-04's
	// devices after their removal (D343).
	apply(with())
	f.Kept = map[platform.Instance]bool{vr(3): true, vr(4): true}
	// VR-04 comes back before a boot: its device again. VR-03's is
	// deleted by the same commit.
	log = apply(with("VR-04"))
	if !slices.Contains(log, "instance VR-04 again") || !f.Have[vr(4)] || !strings.Contains(f.Routing, "10.99.0.0/24") {
		t.Errorf("VR-04 again: %q, have %v, routing %q", log, f.Have[vr(4)], f.Routing)
	}
	if !slices.Contains(log, "remove instance VR-03") || f.Kept[vr(3)] || f.Have[vr(3)] {
		t.Errorf("the kept VR-03 was not deleted: %q, kept %v", log, f.Kept)
	}
	// The next commit has nothing left to delete.
	if log := apply(with("VR-04")); slices.ContainsFunc(log, func(l string) bool { return strings.HasPrefix(l, "remove instance") }) {
		t.Errorf("second commit: %q", log)
	}
}
