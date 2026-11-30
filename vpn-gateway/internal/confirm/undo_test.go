// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package confirm

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
)

func converted(t *testing.T) (string, *platform.Fake) {
	dir := t.TempDir()
	st := &localstate.State{Labels: map[string]localstate.Assignment{localstate.MgmtLabel: {Device: "enX0", MAC: "02:00:00:00:00:00"}},
		Swap: []platform.SwapRecord{{Device: "/dev/disk/by-partuuid/x", Source: "UUID=y"}}}
	if err := localstate.Save(dir, st); err != nil {
		t.Fatal(err)
	}
	if err := Arm(dir, t0); err != nil {
		t.Fatal(err)
	}
	f := platform.NewFake()
	if _, err := f.StartAtBoot(context.Background(), "/usr/sbin/vgwd"); err != nil {
		t.Fatal(err)
	}
	f.Log = nil
	return dir, f
}

func TestUndo(t *testing.T) {
	dir, f := converted(t)
	if err := Undo(context.Background(), f, f, dir); err != nil {
		t.Fatal(err)
	}
	if want := []string{"restore swap /dev/disk/by-partuuid/x", "no start at boot", "reboot"}; !reflect.DeepEqual(f.Log, want) {
		t.Fatalf("log %v, want %v", f.Log, want)
	}
	if _, err := localstate.Load(dir); err != localstate.ErrNotConverted {
		t.Fatalf("still recorded as converted: %v", err)
	}
	if _, pending, _ := Pending(dir); pending {
		t.Fatal("marker left behind: the next boot would undo again")
	}
}

func TestUndoRebootsEvenWhenAStepFails(t *testing.T) {
	dir, f := converted(t)
	f.FailOn = "no start at boot"
	if err := Undo(context.Background(), f, f, dir); err == nil {
		t.Fatal("the failure was not reported")
	}
	if len(f.Log) != 2 || f.Log[1] != "reboot" {
		t.Fatalf("log %v: the reboot must still be requested", f.Log)
	}
	if _, err := os.Stat(filepath.Join(dir, localstate.FileName)); err == nil {
		t.Fatal("state file kept")
	}
}
