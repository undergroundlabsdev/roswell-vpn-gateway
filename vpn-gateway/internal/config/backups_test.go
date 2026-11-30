// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

const backupsText = `
backups:
  enabled: true
  server: backup.lab.test
  user: roswell
  directory: /srv/backups/roswell
  host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
  schedule: weekly
  weekday: sunday
  time: "02:30"
  passphrase: a-passphrase-of-the-backups
`

// Scheduled backups (D320): what is checked, and the passphrase kept out
// of every view and kept when its placeholder comes back.
func TestBackups(t *testing.T) {
	c, err := Parse([]byte(backupsText))
	if err != nil {
		t.Fatal(err)
	}
	if ps := said(c); ps != "" {
		t.Fatalf("%s", ps)
	}
	if c.Backups.PortOf() != 22 {
		t.Errorf("port %d", c.Backups.PortOf())
	}
	red := c.Redact()
	if red.Backups.Passphrase != Redacted || c.Backups.Passphrase == Redacted {
		t.Errorf("redacted %q, kept %q", red.Backups.Passphrase, c.Backups.Passphrase)
	}
	if missing := red.restoreFlat(c); len(missing) != 0 || red.Backups.Passphrase != "a-passphrase-of-the-backups" {
		t.Errorf("restored %q, missing %v", red.Backups.Passphrase, missing)
	}
	for change, want := range map[string]string{
		"schedule: weekly":                        "", // a placeholder, replaced below
		"time: \"02:30\"":                         "time: \"25:00\"",
		"weekday: sunday":                         "weekday: someday",
		"user: roswell":                           "user: \"ros well\"",
		"/srv/backups/roswell":                    "/srv/back\\nups",
		"passphrase: a-passphrase-of-the-backups": "passphrase: short",
		"host_key: ssh-ed25519":                   "host_key: not-a-key",
	} {
		if want == "" {
			continue
		}
		c, err := Parse([]byte(strings.Replace(backupsText, change, want, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if ps := said(c); ps == "" {
			t.Errorf("%q accepted", want)
		}
	}
}

// Where the backups go is a superuser's to change (D320): a backup holds
// the gateway's keys, as a gateway bundle does.
func TestBackupsAreASuperusersPart(t *testing.T) {
	c, _ := Parse([]byte(backupsText))
	o, _ := Parse([]byte(strings.Replace(backupsText, "backup.lab.test", "elsewhere.test", 1)))
	if parts := strings.Join(c.SuperuserParts(o), ","); !strings.Contains(parts, "the scheduled backups") {
		t.Errorf("parts: %s", parts)
	}
	if parts := c.SuperuserParts(c); len(parts) != 0 {
		t.Errorf("unchanged: %v", parts)
	}
}
