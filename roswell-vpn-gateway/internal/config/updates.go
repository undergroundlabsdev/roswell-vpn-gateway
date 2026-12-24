// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

// UpdateSchedule is when the gateways install the updates of the operating
// system by themselves (D374). It is the cluster's: one schedule for both
// members, which take the updates one after the other.
//
// Each state has one form: an empty Install is security updates only, an
// empty Restart is no restart. The words of the defaults are taken too and
// kept as written.
type UpdateSchedule struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled"`
	// Schedule is daily or weekly; Weekday (weekly) monday to sunday; Time
	// "HH:MM" in the gateway's time zone, as for the backups.
	Schedule string `yaml:"schedule,omitempty" json:"schedule"`
	Weekday  string `yaml:"weekday,omitempty" json:"weekday,omitempty"`
	Time     string `yaml:"time,omitempty" json:"time"`
	// Install: "security" (or empty), the security updates only: those of
	// Debian's security repository and of the product's own repository;
	// "all", every waiting update.
	Install string `yaml:"install,omitempty" json:"install,omitempty"`
	// Restart: "no" (or empty), never; "when-necessary", in the update
	// window, when an installed update makes a restart necessary.
	Restart string `yaml:"restart,omitempty" json:"restart,omitempty"`
}

// What a scheduled update installs, and when it restarts the gateway.
const (
	UpdateSecurity      = "security"
	UpdateAll           = "all"
	UpdateNoRestart     = "no"
	UpdateWhenNecessary = "when-necessary"
)

// On reports whether the gateways install updates on the schedule.
func (u *UpdateSchedule) On() bool { return u != nil && u.Enabled }

// InstallOf is what a scheduled update installs.
func (u *UpdateSchedule) InstallOf() string {
	if u != nil && u.Install == UpdateAll {
		return UpdateAll
	}
	return UpdateSecurity
}

// RestartWhenNecessary reports whether a scheduled update restarts the
// gateway, in the update window, when an update makes it necessary.
func (u *UpdateSchedule) RestartWhenNecessary() bool {
	return u != nil && u.Restart == UpdateWhenNecessary
}

func (c *Config) validateUpdates(ps *problems) {
	u := c.Updates
	if u == nil {
		return
	}
	const where = "Updates"
	switch u.Schedule {
	case BackupDaily:
	case BackupWeekly:
		if !has(Weekdays, u.Weekday) {
			ps.add(where, "a weekly update must have a day of the week, monday to sunday")
		}
	default:
		ps.add(where, "the schedule must be daily or weekly")
	}
	if !backupTime.MatchString(u.Time) {
		ps.add(where, "the time must be HH:MM, 00:00 to 23:59")
	}
	switch u.Install {
	case "", UpdateSecurity, UpdateAll:
	default:
		ps.add(where, "install must be security or all")
	}
	switch u.Restart {
	case "", UpdateNoRestart, UpdateWhenNecessary:
	default:
		ps.add(where, "restart must be no or when-necessary")
	}
}
