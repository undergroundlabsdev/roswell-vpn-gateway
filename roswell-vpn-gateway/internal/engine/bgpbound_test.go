// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"fmt"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/control"
)

// F54 (D363): a neighbor that announces very much does not push the others'
// routes out of the table that is shown, nor make it too large to show.
func TestATableHasRoomForEveryNeighbor(t *testing.T) {
	var all []control.BGPTableRoute
	add := func(from string, n int) {
		for i := 0; i < n; i++ {
			all = append(all, control.BGPTableRoute{Prefix: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), From: from, ASPath: "65010"})
		}
	}
	add("192.0.2.1", 20000)
	add("192.0.2.2", 5)
	add("192.0.2.3", 1500)
	all[3].ASPath = strings.Repeat("65010 ", 1000)
	out, more := boundRoutes(all)
	count := map[string]int{}
	for _, r := range out {
		count[r.From]++
		if len(r.ASPath) > maxASPath+4 {
			t.Errorf("an AS path of %d characters", len(r.ASPath))
		}
	}
	if len(out) != MaxRoutes || more != 21505-MaxRoutes || count["192.0.2.2"] != 5 || count["192.0.2.3"] < 900 || count["192.0.2.1"] < 900 {
		t.Errorf("%d shown, %d left out: %v", len(out), more, count)
	}
	if out, more := boundRoutes(all[20000:20010]); len(out) != 10 || more != 0 {
		t.Errorf("a small table: %d shown, %d left out", len(out), more)
	}
}
