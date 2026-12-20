// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package initflow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"roswell-vpn-gateway/internal/platform"
)

// A gateway that is converted is not converted again: its labelled ports
// would be moved to VR-HOLD, with nothing that puts them back (D362).
func TestAConvertedGatewayIsLeftAlone(t *testing.T) {
	lx := platform.NewLinux()
	lx.SysRoot, lx.StateDir = t.TempDir(), t.TempDir()
	link := filepath.Join(lx.SysRoot, platform.BootLink)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(link, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if c, err := Prepare(context.Background(), lx); !errors.Is(err, ErrConverted) || c != nil {
		t.Fatalf("%+v %v", c, err)
	}
}

// Only a conversion carried out to its end and confirmed goes without the
// timer: a run after one that failed half way, with the local state saved
// already, is confirmed again (D306).
func TestNeedsConfirm(t *testing.T) {
	cases := []struct {
		fresh, pending, enabled, want bool
	}{
		{true, false, false, true},  // never converted
		{false, false, false, true}, // failed after the ports were placed
		{false, true, true, true},   // waits for its confirmation
		{false, true, false, true},  // failed after the timer started
		{false, false, true, false}, // converted and confirmed
	}
	for _, c := range cases {
		if got := NeedsConfirm(c.fresh, c.pending, c.enabled); got != c.want {
			t.Errorf("fresh %v pending %v enabled %v: %v", c.fresh, c.pending, c.enabled, got)
		}
	}
}
