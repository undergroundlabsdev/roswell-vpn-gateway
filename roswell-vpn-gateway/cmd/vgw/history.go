// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"roswell-vpn-gateway/internal/control"
)

// cliUser is who uses "vgw", for the history of the configuration (D318):
// the admin sudo names, or root; and the package's script when dpkg runs
// it (the trigger of D340), which dpkg says in its environment.
func cliUser() string {
	who := "root"
	if u := os.Getenv("SUDO_USER"); u != "" {
		who = u
	}
	if pkg, script := os.Getenv("DPKG_MAINTSCRIPT_PACKAGE"), os.Getenv("DPKG_MAINTSCRIPT_NAME"); pkg != "" && script != "" {
		who += ", through " + pkg + " " + script
	}
	return who + " (vgw)"
}

// historyText is "vgw show revisions": the running configuration, then the
// kept revisions, newest first. A revision kept before numbers were noted
// shows dashes.
func historyText(resp *control.Response, loc *time.Location) string {
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "Revision\tSince\tBy\tID")
	line := func(r control.Revision, id string) {
		num, since, by := "–", "–", "–"
		if r.Number > 0 {
			num = strconv.Itoa(r.Number)
		}
		if !r.Since.IsZero() {
			since = r.Since.In(loc).Format("2006-01-02 15:04")
		}
		if r.By != "" {
			by = r.By
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", num, since, by, id)
	}
	if resp.Running != nil {
		line(*resp.Running, "(running)")
	}
	for _, r := range resp.History {
		line(r, r.ID)
	}
	w.Flush()
	return b.String()
}

// backupText is "vgw backup status" (D320).
func backupText(b *control.BackupInfo, loc *time.Location) string {
	when := func(t time.Time) string {
		if t.IsZero() {
			return "none"
		}
		return t.In(loc).Format("2006-01-02 15:04")
	}
	out := fmt.Sprintf("Key:          %s\nLast try:     %s\nLast success: %s", b.PublicKey, when(b.Attempt), when(b.Success))
	if b.File != "" && !b.Success.IsZero() {
		out += ", " + b.File
	}
	out += "\n"
	if b.Error != "" {
		out += "Failed:       " + b.Error + "\n"
	}
	return out
}
