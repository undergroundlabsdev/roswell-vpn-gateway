// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package initflow

import "testing"

// Only a conversion carried out to its end and confirmed goes without the
// timer: a run after one that failed half way, with the local state saved
// already, is confirmed again (D306).
func TestNeedsConfirm(t *testing.T) {
	cases := []struct {
		fresh, pending, enabled, want bool
	}{
		{true, false, false, true},  // never converted
		{false, false, false, true}, // failed after the ports were placed
		{false, true, true, true},   // waits for its confirmation
		{false, true, false, true},  // failed after the timer started
		{false, false, true, false}, // converted and confirmed
	}
	for _, c := range cases {
		if got := NeedsConfirm(c.fresh, c.pending, c.enabled); got != c.want {
			t.Errorf("fresh %v pending %v enabled %v: %v", c.fresh, c.pending, c.enabled, got)
		}
	}
}
