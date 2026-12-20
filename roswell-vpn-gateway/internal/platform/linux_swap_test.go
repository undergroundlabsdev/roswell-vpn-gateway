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
	// Two partitions, named by their partition identifiers as the record
	// names them.
	for dev, id := range map[string]string{"xvda3": "62e1ce61", "xvdb1": "7a7a7a7a"} {
		must(os.WriteFile(filepath.Join(dir, "dev", dev), nil, 0o600))
		must(os.Symlink(filepath.Join("..", "..", dev), filepath.Join(dir, "dev/disk/by-partuuid", id)))
	}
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

// swapOn makes the raw partition the swap in use, as the operating system
// had it before the conversion.
func swapOn(t *testing.T, l *Linux, dev string) {
	t.Helper()
	line := "Filename Type Size Used Priority\n" + l.path("dev/"+dev) + " partition 1090556 0 -2\n"
	if err := os.WriteFile(l.proc("swaps"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
}

const (
	wantCrypttab = "roswell-swap /dev/disk/by-partuuid/62e1ce61 /dev/urandom plain,cipher=aes-xts-plain64,size=512,swap\n"
	wantFstabMap = "/dev/mapper/roswell-swap none swap sw 0 0\n"
)

// The area is handed to systemd's own encrypted swap (D327): a crypttab
// line with a random key at every boot and an fstab line for the mapped
// device, so that the area is never claimed as plain swap at boot.
func TestTakeOverAndRestore(t *testing.T) {
	l, calls := root(t)
	ctx := context.Background()
	swapOn(t, l, "xvda3")
	a := SwapArea{Source: "UUID=bf8c82da-2030-46e6-82d6-c839485a0a34", Device: "/dev/disk/by-partuuid/62e1ce61"}
	r, err := l.TakeOverSwap(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if r.UUID != "bf8c82da-2030-46e6-82d6-c839485a0a34" || !strings.HasPrefix(r.Resume, "RESUME=UUID=") || r.Name != "roswell-swap" {
		t.Fatalf("record %+v", r)
	}
	fst, _ := os.ReadFile(l.path(fstabFile))
	if !strings.Contains(string(fst), swapComment+"UUID=bf8c82da") {
		t.Fatalf("entry not commented out:\n%s", fst)
	}
	if !strings.HasSuffix(string(fst), wantFstabMap) {
		t.Fatalf("no fstab line for the encrypted device:\n%s", fst)
	}
	// Every other line is untouched.
	if strings.Count(string(fst), "\n") != strings.Count(debianFstab, "\n")+1 || !strings.Contains(string(fst), "\nUUID=3085f021") {
		t.Fatalf("other lines changed:\n%s", fst)
	}
	if ct, _ := os.ReadFile(l.path(crypttabFile)); string(ct) != wantCrypttab {
		t.Fatalf("crypttab = %q", ct)
	}
	if res, _ := os.ReadFile(l.path(resumeFile)); string(res) != "RESUME=none\n" {
		t.Fatalf("resume = %q", res)
	}
	want := []string{
		"swapoff " + l.path("dev/xvda3"),
		"systemctl daemon-reload",
		`systemctl start systemd-cryptsetup@roswell\x2dswap.service dev-mapper-roswell\x2dswap.swap`,
	}
	for _, w := range append([]string{"update-initramfs -u"}, want...) {
		if !contains(*calls, w) {
			t.Fatalf("missing %q in %v", w, *calls)
		}
	}
	// Plain swap is off before the encrypted swap starts on the same area.
	if index(*calls, want[0]) > index(*calls, want[2]) {
		t.Fatalf("order: %v", *calls)
	}
	// Nothing is opened by the product itself any more.
	for _, c := range *calls {
		if strings.HasPrefix(c, "cryptsetup ") || strings.HasPrefix(c, "mkswap ") || strings.HasPrefix(c, "swapon ") {
			t.Fatalf("the product ran %q itself", c)
		}
	}

	*calls = nil
	if err := l.RestoreSwap(ctx, r); err != nil {
		t.Fatal(err)
	}
	fst, _ = os.ReadFile(l.path(fstabFile))
	if string(fst) != debianFstab {
		t.Fatalf("fstab not restored:\n%s", fst)
	}
	if _, err := os.Stat(l.path(crypttabFile)); !os.IsNotExist(err) {
		ct, _ := os.ReadFile(l.path(crypttabFile))
		t.Fatalf("crypttab left behind: %q", ct)
	}
	if res, _ := os.ReadFile(l.path(resumeFile)); string(res) != r.Resume {
		t.Fatalf("resume not restored: %q", res)
	}
	// The undo runs in vgwd, whose AppArmor profile does not let it
	// rebuild the boot image (D339): the file alone goes back.
	if contains(*calls, "update-initramfs -u") {
		t.Fatalf("the undo rebuilt the boot image: %v", *calls)
	}
	if !contains(*calls, "mkswap -q -f -U bf8c82da-2030-46e6-82d6-c839485a0a34 /dev/disk/by-partuuid/62e1ce61") {
		t.Fatalf("swap area not recreated with its UUID: %v", *calls)
	}
	if !contains(*calls, "systemctl daemon-reload") {
		t.Fatalf("systemd not told: %v", *calls)
	}
}

// A crypttab that was there before keeps its own lines at the undo.
func TestRestoreKeepsOtherCrypttabLines(t *testing.T) {
	l, _ := root(t)
	ctx := context.Background()
	other := "data UUID=1234 none luks\n"
	if err := os.WriteFile(l.path(crypttabFile), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := l.TakeOverSwap(ctx, SwapArea{Source: "UUID=bf8c82da-2030-46e6-82d6-c839485a0a34", Device: "/dev/disk/by-partuuid/62e1ce61"})
	if err != nil {
		t.Fatal(err)
	}
	if ct, _ := os.ReadFile(l.path(crypttabFile)); string(ct) != other+wantCrypttab {
		t.Fatalf("crypttab = %q", ct)
	}
	if fi, _ := os.Stat(l.path(crypttabFile)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if err := l.RestoreSwap(ctx, r); err != nil {
		t.Fatal(err)
	}
	if ct, _ := os.ReadFile(l.path(crypttabFile)); string(ct) != other {
		t.Fatalf("crypttab = %q", ct)
	}
}

// A second area gets a name of its own instead of colliding with the first.
func TestSecondAreaHasItsOwnName(t *testing.T) {
	l, calls := root(t)
	ctx := context.Background()
	fst := debianFstab + "UUID=77777777-0000-0000-0000-000000000000 none swap sw 0 0\n"
	if err := os.WriteFile(l.path(fstabFile), []byte(fst), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := l.TakeOverSwap(ctx, SwapArea{Source: "UUID=bf8c82da-2030-46e6-82d6-c839485a0a34", Device: "/dev/disk/by-partuuid/62e1ce61"}); err != nil {
		t.Fatal(err)
	}
	r2, err := l.TakeOverSwap(ctx, SwapArea{Source: "UUID=77777777-0000-0000-0000-000000000000", Device: "/dev/disk/by-partuuid/7a7a7a7a"})
	if err != nil {
		t.Fatal(err)
	}
	if r2.Name != "roswell-swap-2" {
		t.Fatalf("second name %q", r2.Name)
	}
	ct, _ := os.ReadFile(l.path(crypttabFile))
	if want := wantCrypttab + "roswell-swap-2 /dev/disk/by-partuuid/7a7a7a7a /dev/urandom plain,cipher=aes-xts-plain64,size=512,swap\n"; string(ct) != want {
		t.Fatalf("crypttab = %q", ct)
	}
	if !contains(*calls, `systemctl start systemd-cryptsetup@roswell\x2dswap\x2d2.service dev-mapper-roswell\x2dswap\x2d2.swap`) {
		t.Fatalf("calls %v", *calls)
	}
}

// A gateway converted before D327 has its record and the commented fstab
// line, and the encrypted swap vgwd opened under the same name. The upgrade
// writes the two lines and tells systemd, and touches the swap in use not
// at all: systemd opens it from the next boot on.
func TestEnsureSwapMigratesAnEarlierConversion(t *testing.T) {
	l, calls := root(t)
	ctx := context.Background()
	old := strings.Replace(debianFstab, "UUID=bf8c82da", swapComment+"UUID=bf8c82da", 1)
	if err := os.WriteFile(l.path(fstabFile), []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	r := SwapRecord{Device: "/dev/disk/by-partuuid/62e1ce61", Source: "UUID=bf8c82da-2030-46e6-82d6-c839485a0a34", UUID: "bf8c82da-2030-46e6-82d6-c839485a0a34"}
	changed, err := l.EnsureSwap(ctx, r)
	if err != nil || !changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	if ct, _ := os.ReadFile(l.path(crypttabFile)); string(ct) != wantCrypttab {
		t.Fatalf("crypttab = %q", ct)
	}
	if fst, _ := os.ReadFile(l.path(fstabFile)); string(fst) != old+wantFstabMap {
		t.Fatalf("fstab:\n%s", fst)
	}
	if want := []string{"systemctl daemon-reload"}; !equal(*calls, want) {
		t.Fatalf("calls %v, want %v", *calls, want)
	}
	*calls = nil
	changed, err = l.EnsureSwap(ctx, r)
	if err != nil || changed || len(*calls) != 0 {
		t.Fatalf("second run: changed %v, err %v, calls %v", changed, err, *calls)
	}
}

// An fstab without a final newline gets the line on a line of its own.
func TestEnsureLineAfterMissingNewline(t *testing.T) {
	l, _ := root(t)
	if err := os.WriteFile(l.path(fstabFile), []byte("UUID=x / ext4 defaults 0 1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := l.EnsureSwap(context.Background(), SwapRecord{Device: "/dev/disk/by-partuuid/62e1ce61"}); err != nil {
		t.Fatal(err)
	}
	if fst, _ := os.ReadFile(l.path(fstabFile)); string(fst) != "UUID=x / ext4 defaults 0 1\n"+wantFstabMap {
		t.Fatalf("fstab %q", fst)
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
	if _, err := os.Stat(l.path(crypttabFile)); !os.IsNotExist(err) {
		t.Fatal("crypttab written although the area was refused")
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

func index(list []string, want string) int {
	for i, s := range list {
		if s == want {
			return i
		}
	}
	return -1
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
