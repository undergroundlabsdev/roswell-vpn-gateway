// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

// A login name is written to the log before anybody is known: one of any
// length makes a short line (D359).
func TestALongLoginNameMakesAShortLogLine(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	e := setup(t)
	e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": strings.Repeat("a", 300000), "password": "nope-nope-nope"})
	found := false
	for _, l := range strings.Split(buf.String(), "\n") {
		found = found || strings.Contains(l, "login refused: wrong name or password")
		if len(l) > 2000 {
			t.Errorf("a log line of %d characters", len(l))
		}
	}
	if !found {
		t.Error("the refused login is not in the log")
	}
}
