// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const debianFstab = `# /etc/fstab: static file system information.
UUID=3085f021-1d43-4057-b410-c2118316fe94 /               ext4    errors=remount-ro 0       1
UUID=bf8c82da-2030-46e6-82d6-c839485a0a34 none            swap    sw              0       0
/swapfile none swap sw 0 0
/dev/sr0        /media/cdrom0   udf,iso9660 user,noauto     0       0
`

// root builds a small file tree that looks like a Debian install.
func root(t *testing.T) (*Linux, *[]string) {
	t.Helper()
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"etc/initramfs-tools/conf.d", "dev/disk/by-uuid", "dev/disk/by-partuuid", "proc"} {
		must(os.MkdirAll(filepath.Join(dir, d), 0o755))
	}
	must(os.WriteFile(filepath.Join(dir, "etc/fstab"), []byte(debianFstab), 0o644))
	must(os.WriteFile(filepath.Join(dir, resumeFile), []byte("RESUME=UUID=bf8c82da-2030-46e6-82d6-c839485a0a34\n"), 0o644))
	must(os.WriteFile(filepath.Join(dir, "swapfile"), nil, 0o600))
	must(os.WriteFile(filepath.Join(dir, "proc/swaps"), []byte("Filename Type Size Used Priority\n"), 0o644))
	var calls []string
	l := &Linux{SysRoot: dir, run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "blkid" && len(args) > 1 && args[1] == "export" {
			return []byte("DEVNAME=/dev/xvda3\nUUID=bf8c82da-2030-46e6-82d6-c839485a0a34\nTYPE=swap\n"), nil
		}
		return nil, nil
	}}
	return l, &calls
}

func TestFstabSwapEntries(t *testing.T) {
	_, _, src := fstabSwap(debianFstab)
	if len(src) != 2 || src[0] != "UUID=bf8c82da-2030-46e6-82d6-c839485a0a34" || src[1] != "/swapfile" {
		t.Fatalf("sources %v", src)
	}
}

func TestSwapFileCannotBeEncrypted(t *testing.T) {
	l, _ := root(t)
	// fstab names the file by its path inside the test tree.
	fst := strings.ReplaceAll(debianFstab, "/swapfile", filepath.Join(l.SysRoot, "swapfile"))
	if err := os.WriteFile(l.path(fstabFile), []byte(fst), 0o644); err != nil {
		t.Fatal(err)
	}
	areas, err := l.SwapAreas(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(areas) != 2 {
		t.Fatalf("areas %+v", areas)
	}
	if areas[0].Device != "" || !strings.Contains(areas[0].Reason, "cannot find the device") {
		t.Errorf("unresolvable area: %+v", areas[0])
	}
	if areas[1].Device != "" || !strings.Contains(areas[1].Reason, "file") {
		t.Errorf("swap file: %+v", areas[1])
	}
}

func TestTakeOverAndRestore(t *testing.T) {
	l, calls := root(t)
	ctx := context.Background()
	a := SwapArea{Source: "UUID=bf8c82da-2030-46e6-82d6-c839485a0a34", Device: "/dev/disk/by-partuuid/62e1ce61"}
	r, err := l.TakeOverSwap(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if r.UUID != "bf8c82da-2030-46e6-82d6-c839485a0a34" || !strings.HasPrefix(r.Resume, "RESUME=UUID=") {
		t.Fatalf("record %+v", r)
	}
	fst, _ := os.ReadFile(l.path(fstabFile))
	if !strings.Contains(string(fst), swapComment+"UUID=bf8c82da") {
		t.Fatalf("entry not commented out:\n%s", fst)
	}
	// Every other line is untouched.
	if strings.Count(string(fst), "\n") != strings.Count(debianFstab, "\n") || !strings.Contains(string(fst), "\nUUID=3085f021") {
		t.Fatalf("other lines changed:\n%s", fst)
	}
	if res, _ := os.ReadFile(l.path(resumeFile)); string(res) != "RESUME=none\n" {
		t.Fatalf("resume = %q", res)
	}
	if !contains(*calls, "update-initramfs -u") {
		t.Fatalf("boot image not rebuilt: %v", *calls)
	}

	*calls = nil
	if err := l.RestoreSwap(ctx, r); err != nil {
		t.Fatal(err)
	}
	fst, _ = os.ReadFile(l.path(fstabFile))
	if string(fst) != debianFstab {
		t.Fatalf("fstab not restored:\n%s", fst)
	}
	if res, _ := os.ReadFile(l.path(resumeFile)); string(res) != r.Resume {
		t.Fatalf("resume not restored: %q", res)
	}
	if !contains(*calls, "mkswap -q -f -U bf8c82da-2030-46e6-82d6-c839485a0a34 /dev/disk/by-partuuid/62e1ce61") {
		t.Fatalf("swap area not recreated with its UUID: %v", *calls)
	}
}

func TestTakeOverRefusesWhatIsNotSwap(t *testing.T) {
	l, _ := root(t)
	l.run = func(context.Context, string, ...string) ([]byte, error) { return []byte("TYPE=ext4\n"), nil }
	_, err := l.TakeOverSwap(context.Background(), SwapArea{Source: "UUID=bf8c82da-2030-46e6-82d6-c839485a0a34", Device: "/dev/disk/by-partuuid/x"})
	if err == nil || !strings.Contains(err.Error(), "not swap") {
		t.Fatalf("err = %v", err)
	}
	if fst, _ := os.ReadFile(l.path(fstabFile)); string(fst) != debianFstab {
		t.Fatal("fstab changed although the area was refused")
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
