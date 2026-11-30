// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package backup

import (
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
)

// A backup is due once its time has passed and none succeeded since; a
// failed one is tried again after 30 minutes; a gateway that was off at
// the time makes it when it is back (D320).
func TestDue(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	daily := &config.Backups{Enabled: true, Schedule: config.BackupDaily, Time: "02:30"}
	weekly := &config.Backups{Enabled: true, Schedule: config.BackupWeekly, Weekday: "sunday", Time: "02:30"}
	for _, c := range []struct {
		b    *config.Backups
		now  string
		last Last
		want bool
	}{
		{daily, "2026-11-30 02:29", Last{Success: at("2026-11-29 02:31")}, false},
		{daily, "2026-11-30 02:30", Last{Success: at("2026-11-29 02:31")}, true},
		{daily, "2026-11-30 09:00", Last{Success: at("2026-11-30 02:31")}, false},
		{daily, "2026-11-30 09:00", Last{}, true},
		{daily, "2026-11-30 02:50", Last{Success: at("2026-11-29 02:31"), Attempt: at("2026-11-30 02:30")}, false},
		{daily, "2026-11-30 03:01", Last{Success: at("2026-11-29 02:31"), Attempt: at("2026-11-30 02:30")}, true},
		// 2026-11-29 is a Sunday.
		{weekly, "2026-11-30 03:00", Last{Success: at("2026-11-29 02:31")}, false},
		{weekly, "2026-12-05 23:00", Last{Success: at("2026-11-29 02:31")}, false},
		{weekly, "2026-12-06 02:31", Last{Success: at("2026-11-29 02:31")}, true},
		{weekly, "2026-12-01 10:00", Last{}, true},
		{&config.Backups{Schedule: config.BackupDaily, Time: "02:30"}, "2026-11-30 09:00", Last{}, false},
		// A success stamped while the clock was ahead does not stop them.
		{daily, "2026-11-30 09:00", Last{Success: at("2027-01-01 02:31"), Attempt: at("2027-01-01 02:30")}, true},
	} {
		if got := Due(c.b, at(c.now), c.last); got != c.want {
			t.Errorf("%s %s, last %+v: %v", c.b.Schedule, c.now, c.last, got)
		}
	}
	if got := Name("gw1.lab.test", at("2026-11-30 02:30")); got != "gw1.lab.test-20261130-0230.bundle" {
		t.Errorf("%q", got)
	}
}
