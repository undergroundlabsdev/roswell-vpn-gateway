// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package localzone

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A program that runs follows a change of the system's time zone.
func TestGetFollowsTheLink(t *testing.T) {
	dir := t.TempDir()
	old := Path
	Path = filepath.Join(dir, "localtime")
	defer func() { Path = old; forget() }()
	link := func(zone string) {
		t.Helper()
		_ = os.Remove(Path)
		if err := os.Symlink("/usr/share/zoneinfo/"+zone, Path); err != nil {
			t.Fatal(err)
		}
		forget()
	}
	at := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	link("Asia/Kolkata")
	if got := In(at).Format("15:04 MST"); got != "17:30 IST" {
		t.Errorf("in Asia/Kolkata: %s", got)
	}
	link("America/New_York")
	if got := In(at).Format("15:04 MST"); got != "08:00 EDT" {
		t.Errorf("after the change to America/New_York: %s", got)
	}
	// A link that names no zone of this system changes nothing.
	link("Nowhere/Atlantis")
	if got := In(at).Format("15:04 MST"); got != "08:00 EDT" {
		t.Errorf("after a link to a zone that does not exist: %s", got)
	}
	// Without a look at the link, the answer is the one of before.
	_ = os.Remove(Path)
	_ = os.Symlink("/usr/share/zoneinfo/Asia/Kolkata", Path)
	if got := In(at).Format("15:04 MST"); got != "08:00 EDT" {
		t.Errorf("the link was read again at once: %s", got)
	}
}
