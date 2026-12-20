// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"testing"
	"time"

	"roswell-vpn-gateway/internal/control"
)

// "vgw" says who uses it, for the history (D318): the user sudo names.
func TestCLIUser(t *testing.T) {
	t.Setenv("SUDO_USER", "admin")
	if got := cliUser(); got != "admin (vgw)" {
		t.Errorf("%q", got)
	}
	t.Setenv("SUDO_USER", "")
	if got := cliUser(); got != "root (vgw)" {
		t.Errorf("%q", got)
	}
	// Run by the package's trigger (D340), under apt run with sudo.
	t.Setenv("SUDO_USER", "admin")
	t.Setenv("DPKG_MAINTSCRIPT_PACKAGE", "roswell-vpn-gateway")
	t.Setenv("DPKG_MAINTSCRIPT_NAME", "postinst")
	if got := cliUser(); got != "admin, through roswell-vpn-gateway postinst (vgw)" {
		t.Errorf("%q", got)
	}
}

// "vgw show revisions": the running configuration, then the kept ones.
func TestHistoryText(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	got := historyText(&control.Response{
		Running: &control.Revision{Number: 7, Since: at.Add(time.Hour), By: "bob"},
		History: []control.Revision{
			{ID: "20261130T110000.000000000Z", Number: 6, Since: at, Until: at.Add(time.Hour), By: "alice"},
			{ID: "20261101T090000.000000000Z", Until: at.Add(-29 * 24 * time.Hour)},
		}}, time.UTC)
	want := "Revision  Since             By     ID\n" +
		"7         2026-11-30 11:00  bob    (running)\n" +
		"6         2026-11-30 10:00  alice  20261130T110000.000000000Z\n" +
		"–         –                 –      20261101T090000.000000000Z\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// "vgw backup status": the key to put on the server and the last backup.
func TestBackupText(t *testing.T) {
	at := time.Date(2026, 11, 30, 2, 30, 0, 0, time.UTC)
	got := backupText(&control.BackupInfo{PublicKey: "ssh-ed25519 AAAAgw roswell@gw1", Attempt: at, Error: "Permission denied (publickey)."}, time.UTC)
	want := "Key:          ssh-ed25519 AAAAgw roswell@gw1\nLast try:     2026-11-30 02:30\nLast success: none\nFailed:       Permission denied (publickey).\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
