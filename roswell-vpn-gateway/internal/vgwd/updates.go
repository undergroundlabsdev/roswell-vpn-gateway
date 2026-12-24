// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"log"
	"strconv"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/control"
)

// The operating system's updates (D287). What a gateway runs beside the
// product (strongSwan, the routing daemon, the kernel) is the operating
// system's (D268), and its fixes arrive as the operating system's updates.
// Once a day vgwd refreshes the package lists and counts what is waiting,
// so that the Overview can say so. It installs nothing: that is an admin's
// "apt upgrade", at a time of their choosing.

const (
	updatesFirst = 3 * time.Minute
	updatesEvery = 24 * time.Hour
	// While updates wait they are counted again this often, without asking
	// the repositories, so that the notice goes soon after an admin
	// installed them.
	updatesRecount = 10 * time.Minute
)

type updates struct {
	mu   sync.Mutex
	last *control.Updates
	said string
}

func (u *updates) get() *control.Updates {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.last == nil {
		return nil
	}
	c := *u.last
	return &c
}

func (u *updates) check(d *daemon, refresh bool) (waiting bool) {
	// While the update service runs, it refreshes the lists itself: two
	// at once would refuse each other the lock (D374).
	if refresh && d.updateRuns() {
		refresh = false
	}
	r := d.lx.CheckUpdates(d.ctx, refresh)
	out := &control.Updates{Total: r.Total, Security: r.Security, Packages: r.Packages, Reboot: r.Reboot, Problem: r.Problem}
	if !r.Checked.IsZero() {
		out.Checked = r.Checked.Unix()
	}
	u.mu.Lock()
	// The time of the last refresh that worked is kept over one that did
	// not, and a count without a refresh keeps what the last refresh said.
	if out.Checked == 0 && u.last != nil {
		out.Checked = u.last.Checked
	}
	if !refresh && u.last != nil && out.Problem == "" {
		out.Problem = u.last.Problem
	}
	u.last = out
	u.mu.Unlock()
	// Said in the log when it changes, not every day.
	now := ""
	switch {
	case r.Problem != "":
		now = "updates of the operating system: " + r.Problem
	case r.Total > 0:
		now = "updates of the operating system are waiting: " + plural(r.Total, "package") + ", " + plural(r.Security, "security update")
	}
	if now != u.said {
		if now != "" {
			log.Print(now)
		}
		u.said = now
	}
	return r.Total > 0 || r.Reboot
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

func (u *updates) watch(d *daemon) {
	select {
	case <-d.ctx.Done():
		return
	case <-time.After(updatesFirst):
	}
	for {
		waiting := u.check(d, true)
		for next := time.Now().Add(updatesEvery); ; {
			wait := time.Until(next)
			if waiting && wait > updatesRecount {
				wait = updatesRecount
			}
			select {
			case <-d.ctx.Done():
				return
			case <-time.After(wait):
			}
			if !time.Now().Before(next) {
				break
			}
			waiting = u.check(d, false)
		}
	}
}
