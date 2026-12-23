// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// Backups has each gateway upload an encrypted gateway bundle of itself to
// an SFTP server, daily or weekly (D320). It is the cluster's: each
// member uploads its own bundle, under its own host name.
type Backups struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled"`
	// Server: an IP address or a host name; Port 22 when not given.
	Server string `yaml:"server,omitempty" json:"server"`
	Port   int    `yaml:"port,omitempty" json:"port,omitempty"`
	User   string `yaml:"user,omitempty" json:"user"`
	// Directory on the server the bundles go into.
	Directory string `yaml:"directory,omitempty" json:"directory"`
	// HostKey is the server's public key, pinned: one line as OpenSSH
	// writes it ("ssh-ed25519 AAAA..."). No other key is accepted.
	HostKey string `yaml:"host_key,omitempty" json:"host_key"`
	// Schedule is daily or weekly; Weekday (weekly) monday to sunday;
	// Time "HH:MM" in the gateway's time zone.
	Schedule string `yaml:"schedule,omitempty" json:"schedule"`
	Weekday  string `yaml:"weekday,omitempty" json:"weekday,omitempty"`
	Time     string `yaml:"time,omitempty" json:"time"`
	// Passphrase encrypts each bundle: it is needed to import one.
	Passphrase string `yaml:"passphrase,omitempty" json:"passphrase"`
}

// Schedules and weekdays.
const (
	BackupDaily  = "daily"
	BackupWeekly = "weekly"
)

// Weekdays, as the schedule names them, Sunday first as Go counts them.
var Weekdays = []string{"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"}

// On reports whether backups are made.
func (b *Backups) On() bool { return b != nil && b.Enabled }

// SameDestination reports whether two settings send the backups to the same
// place, sealed the same way (D361): the server and the key it proves
// itself with, the account, the directory, and the passphrase. When and
// whether they are made is not part of it. Settings without a server send
// nothing anywhere.
func (b *Backups) SameDestination(o *Backups) bool {
	if b == nil || b.Server == "" {
		return true
	}
	return o != nil && b.Server == o.Server && b.PortOf() == o.PortOf() && b.User == o.User && b.Directory == o.Directory &&
		b.HostKey == o.HostKey && b.Passphrase == o.Passphrase
}

// PortOf is the port, 22 when not given.
func (b *Backups) PortOf() int {
	if b.Port == 0 {
		return 22
	}
	return b.Port
}

var (
	backupUser = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$`)
	backupDir  = regexp.MustCompile(`^[A-Za-z0-9._/~+@=, -]{1,200}$`)
	backupTime = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	hostKeyRe  = regexp.MustCompile(`^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|rsa-sha2-(256|512)|ssh-rsa) [A-Za-z0-9+/]+=*$`)
)

// HostKeyLine reports whether s is one public key line as OpenSSH writes it.
func HostKeyLine(s string) bool {
	if !hostKeyRe.MatchString(s) {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(strings.Fields(s)[1])
	return err == nil
}

func (c *Config) validateBackups(ps *problems) {
	b := c.Backups
	if b == nil {
		return
	}
	const where = "Backups"
	if !b.Enabled && b.Server == "" {
		return
	}
	if !syslogAddress(b.Server) {
		ps.add(where, "the server %q is not an address or a host name", b.Server)
	}
	if b.Port < 0 || b.Port > 65535 {
		ps.add(where, "the port must be a number from 1 to 65535")
	}
	if !backupUser.MatchString(b.User) {
		ps.add(where, "the user can have up to 64 letters, digits and . _ -")
	}
	if !backupDir.MatchString(b.Directory) {
		ps.add(where, "the directory can have up to 200 letters, digits, spaces and . _ / ~ + @ = , -")
	}
	if b.HostKey == "" {
		ps.add(where, "the key of the server is not pinned. Read the key from the server and make sure that it is correct")
	} else if !HostKeyLine(b.HostKey) {
		ps.add(where, "the key of the server is not a public key in the OpenSSH format (ssh-ed25519 AAAA...)")
	}
	switch b.Schedule {
	case BackupDaily:
	case BackupWeekly:
		if !has(Weekdays, b.Weekday) {
			ps.add(where, "a weekly backup must have a day of the week, monday to sunday")
		}
	default:
		ps.add(where, "the schedule must be daily or weekly")
	}
	if !backupTime.MatchString(b.Time) {
		ps.add(where, "the time must be HH:MM, 00:00 to 23:59")
	}
	switch {
	case b.Passphrase == Redacted:
		// The placeholder of a view is never a passphrase: the bundles
		// would be sealed with a word everybody knows.
		ps.add(where, "type the passphrase. The gateway does not have it")
	case len(b.Passphrase) < 12:
		ps.add(where, "the passphrase must have at least 12 characters")
	}
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
