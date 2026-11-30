// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import "testing"

// The picture is left out on a serial console, shown on the screen and in
// a terminal session (D308).
func TestSerial(t *testing.T) {
	for c, want := range map[string]bool{"ttyS0": true, "ttyAMA0": true, "hvc0": true, "ttyUSB0": true, "tty1": false, "pts/0": false, "": false} {
		if serial(c) != want {
			t.Errorf("%q: %v", c, !want)
		}
	}
	if len(ufoArt) == 0 || len(ufoArt) > 8 {
		t.Errorf("the picture has %d lines", len(ufoArt))
	}
}
