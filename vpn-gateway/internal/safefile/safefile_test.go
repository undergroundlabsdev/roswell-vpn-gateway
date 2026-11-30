// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package safefile

import (
	"os"
	"path/filepath"
	"testing"
)

// A link put where the file is, or where a temporary file used to be,
// is replaced; what it points at is neither read, written nor changed.
func TestALinkIsReplacedNotFollowed(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("root's file"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "frr.conf")
	for _, l := range []string{path, path + ".tmp", path + ".new"} {
		if err := os.Symlink(victim, l); err != nil {
			t.Fatal(err)
		}
	}
	changed, err := WriteIfChanged(path, []byte("new"), 0o640, Keep, Keep)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "root's file" {
		t.Fatalf("the link was followed: %q", b)
	}
	if fi, _ := os.Stat(victim); fi.Mode().Perm() != 0o644 {
		t.Fatalf("the target's mode changed: %v", fi.Mode())
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Fatalf("%v %v", fi, err)
	}
	// Same content through a link put there again: still replaced, the
	// target's mode untouched.
	os.Remove(path)
	_ = os.Symlink(victim, path)
	if _, err := WriteIfChanged(path, []byte("root's file"), 0o600, Keep, Keep); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(victim); fi.Mode().Perm() != 0o644 {
		t.Fatalf("chmod went through the link: %v", fi.Mode())
	}
	if _, err := Read(path); err != nil {
		t.Fatalf("the file written: %v", err)
	}
	os.Remove(path)
	_ = os.Symlink(victim, path)
	if _, err := Read(path); !os.IsNotExist(err) {
		t.Fatalf("a link was read: %v", err)
	}
}

func TestSameContentIsNotWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if _, err := WriteIfChanged(path, []byte("a"), 0o600, Keep, Keep); err != nil {
		t.Fatal(err)
	}
	if changed, err := WriteIfChanged(path, []byte("a"), 0o644, Keep, Keep); err != nil || changed {
		t.Fatal(changed, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode())
	}
}
