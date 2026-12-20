// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"time"

	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/watch"
)

// watchOverview is the watchdog's report for the Overview (D315): what it
// did in the last day and what it left to an admin.
func watchOverview(root string, now time.Time) *control.WatchReport {
	st, err := watch.ReadStatus(root)
	r := &control.WatchReport{Running: err == nil && !st.Updated.IsZero() && now.Sub(st.Updated) < 2*time.Minute}
	for i := len(st.Events) - 1; i >= 0 && len(r.Events) < 10; i-- {
		e := st.Events[i]
		if now.Sub(e.At) > 24*time.Hour {
			break
		}
		r.Events = append(r.Events, control.WatchEvent{At: e.At, What: e.What, Did: e.Did, Why: e.Why})
	}
	if r.Running {
		for _, p := range st.Problems {
			r.Problems = append(r.Problems, control.WatchProblem{What: p.What, Text: p.Text, Since: p.Since})
		}
	}
	return r
}
