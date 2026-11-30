// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"os"
	"path/filepath"
	"testing"
)

// Speed and duplex are read as the card says them (D247); a card that
// says nothing, or nonsense, gives nothing.
func TestLinkSpeed(t *testing.T) {
	dir := t.TempDir()
	l := &Linux{SysRoot: dir}
	put := func(dev, speed, duplex string) {
		d := filepath.Join(dir, "sys/class/net", dev)
		_ = os.MkdirAll(d, 0o755)
		if speed != "" {
			_ = os.WriteFile(filepath.Join(d, "speed"), []byte(speed+"\n"), 0o644)
		}
		if duplex != "" {
			_ = os.WriteFile(filepath.Join(d, "duplex"), []byte(duplex+"\n"), 0o644)
		}
	}
	put("eth0", "10000", "full")
	put("eth1", "100", "half")
	put("eth2", "-1", "unknown") // a card without link
	put("eth3", "", "")          // a virtual card: reading fails
	put("eth4", "fast", "both")
	for dev, want := range map[string]struct {
		speed  int
		duplex string
	}{"eth0": {10000, "full"}, "eth1": {100, "half"}, "eth2": {0, "unknown"}, "eth3": {0, ""}, "eth4": {0, ""}, "nothere": {0, ""}, "../eth0": {0, ""}} {
		if s, d := l.linkSpeed(dev); s != want.speed || d != want.duplex {
			t.Errorf("%s: %d %q, want %d %q", dev, s, d, want.speed, want.duplex)
		}
	}
}
