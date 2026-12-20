// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// A program that vgwd or the watchdog starts in a profile of its own takes
// their signals: without the rule it cannot be stopped when its time is up
// or the service ends, and the refusal is in the log (D366, useradd).
func TestAChildProfileTakesItsParentsSignals(t *testing.T) {
	child := regexp.MustCompile(`(?ms)^  profile (\S+) [^\n]*\{\n(.*?)^  \}`)
	for _, parent := range []string{"roswell-vgwd", "roswell-vgw-watchdog"} {
		b, err := os.ReadFile("../../packaging/apparmor/" + parent)
		if err != nil {
			t.Fatal(err)
		}
		all := child.FindAllStringSubmatch(string(b), -1)
		if len(all) < 3 {
			t.Fatalf("%s: only %d child profiles were found", parent, len(all))
		}
		for _, m := range all {
			if !strings.Contains(m[2], "\n    signal (receive) peer="+parent+",\n") {
				t.Errorf("%s: its child profile %s does not take its signals", parent, m[1])
			}
		}
	}
}
