// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The gateway's daemon sets the time zone by the system's link alone
// (D389), and lists the zones from the system's files: it asks no other
// program, which its confinement would refuse.
func TestApplyTimeZone(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"UTC", "Europe/Berlin", "America/New_York", "posix/Europe/Berlin", "right/UTC", "Etc/GMT+5", "zone1970.tab"} {
		p := filepath.Join(root, "usr/share/zoneinfo", f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("TZif"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	l := &Linux{SysRoot: root, run: func(_ context.Context, name string, _ ...string) ([]byte, error) {
		t.Errorf("the program %s was run", name)
		return nil, nil
	}}
	ctx := context.Background()
	if got := l.ZoneNames(); !slices.Equal(got, []string{"UTC", "America/New_York", "Europe/Berlin"}) {
		t.Errorf("the zones: %q", got)
	}
	// Debian 13 keeps no /etc/timezone: the gateway does not make one.
	changed, err := l.ApplyTimeZone(ctx, "America/New_York")
	if err != nil || !changed {
		t.Fatalf("changed %v, %v", changed, err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/timezone")); err == nil {
		t.Error("/etc/timezone was made on a system that keeps none")
	}
	// A system that has the file gets the new name in it.
	if err := os.WriteFile(filepath.Join(root, "etc/timezone"), []byte("America/New_York\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, err = l.ApplyTimeZone(ctx, "Europe/Berlin")
	if err != nil || !changed {
		t.Fatalf("changed %v, %v", changed, err)
	}
	if target, _ := os.Readlink(filepath.Join(root, "etc/localtime")); target != "/usr/share/zoneinfo/Europe/Berlin" {
		t.Errorf("the link leads to %q", target)
	}
	if name, _ := os.ReadFile(filepath.Join(root, "etc/timezone")); string(name) != "Europe/Berlin\n" {
		t.Errorf("/etc/timezone holds %q", name)
	}
	if l.TimeZone() != "Europe/Berlin" {
		t.Errorf("the zone now is %q", l.TimeZone())
	}
	// The same again changes nothing.
	if changed, err = l.ApplyTimeZone(ctx, "Europe/Berlin"); err != nil || changed {
		t.Errorf("the same zone again: changed %v, %v", changed, err)
	}
	// A zone that the system does not have, and a name that leads out of
	// the zone files, leave the link as it is.
	if err := os.WriteFile(filepath.Join(root, "etc/hostname"), []byte("gw1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, zone := range []string{"Europe/Atlantis", "../../../etc/hostname", "/etc/hostname", "Europe", ""} {
		if changed, err = l.ApplyTimeZone(ctx, zone); err == nil || changed {
			t.Errorf("%q: changed %v, %v", zone, changed, err)
		}
	}
	if l.TimeZone() != "Europe/Berlin" {
		t.Errorf("a refused zone changed the link: %q", l.TimeZone())
	}
	if _, err := os.Lstat(filepath.Join(root, "etc/localtime.roswell")); err == nil {
		t.Error("the link of the change in progress was left behind")
	}
}
