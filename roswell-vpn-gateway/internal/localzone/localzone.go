// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package localzone gives the gateway's time zone as the system has it now.
//
// A program reads the system's time zone one time, at its start (package
// time). An admin can change the zone of a running gateway (D389), so a
// program that runs for a long time and shows or uses the time of day asks
// here: a schedule at 02:00 is then 02:00 in the zone of today, and a page
// shows a time in it.
package localzone

import (
	"os"
	"strings"
	"sync"
	"time"
)

// Path is the system's link to the file of its time zone.
var Path = "/etc/localtime"

// every is how often the link is looked at.
const every = 5 * time.Second

var (
	mu      sync.Mutex
	target  string
	loc     *time.Location
	checked time.Time
)

// Get returns the gateway's time zone. While the system does not say which
// it is (no link, or a zone that this system does not know), it is the zone
// that the program started with.
func Get() *time.Location {
	mu.Lock()
	defer mu.Unlock()
	now := time.Now()
	if loc != nil && now.Sub(checked) < every && now.After(checked) {
		return loc
	}
	checked = now
	if loc == nil {
		loc = time.Local
	}
	t, err := os.Readlink(Path)
	if err != nil || t == target {
		return loc
	}
	_, name, ok := strings.Cut(t, "zoneinfo/")
	if !ok {
		return loc
	}
	l, err := time.LoadLocation(name)
	if err != nil {
		return loc
	}
	target, loc = t, l
	return loc
}

// In returns t in the gateway's time zone.
func In(t time.Time) time.Time { return t.In(Get()) }

// Now returns the time now, in the gateway's time zone.
func Now() time.Time { return In(time.Now()) }

// forget makes the next Get look at the link again; for tests.
func forget() {
	mu.Lock()
	defer mu.Unlock()
	checked = time.Time{}
}
