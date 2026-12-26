// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const upgradeSim = `Reading package lists...
Building dependency tree...
Calculating upgrade...
The following packages will be upgraded:
  frr frr-pythontools libc6 tzdata
4 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst libc6 [2.41-12+deb13u4] (2.41-12+deb13u5 Debian:13.9/stable [amd64])
Inst tzdata [2026a-0+deb13u1] (2026b-0+deb13u1 Debian:13.9/stable-updates [all])
Inst frr-pythontools [10.3-3+deb13u1] (10.3-3+deb13u2 Debian-Security:13/stable-security [all]) []
Inst frr [10.3-3+deb13u1] (10.3-3+deb13u2 Debian-Security:13/stable-security [amd64])
Conf libc6 (2.41-12+deb13u5 Debian:13.9/stable [amd64])
Conf frr (10.3-3+deb13u2 Debian-Security:13/stable-security [amd64])
`

func TestUpdatesAreCountedNotInstalled(t *testing.T) {
	total, security, names := parseUpgrades(upgradeSim)
	if total != 4 || security != 2 || strings.Join(names, " ") != "frr-pythontools frr libc6 tzdata" {
		t.Fatalf("%d %d %v", total, security, names)
	}
	if total, _, _ := parseUpgrades("Reading package lists...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"); total != 0 {
		t.Fatal(total)
	}
	// What is run: a refresh of the lists and a simulation, nothing else.
	var ran []string
	l := &Linux{SysRoot: t.TempDir(), run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		if args[0] == "update" {
			return []byte("Err:1 http://deb.debian.org/debian trixie InRelease\n  Could not resolve 'deb.debian.org'\n"), errors.New("exit status 100")
		}
		return []byte(upgradeSim), nil
	}}
	u := l.CheckUpdates(context.Background(), true)
	if u.Total != 4 || u.Security != 2 || !u.Checked.IsZero() || !strings.Contains(u.Problem, "Could not resolve") || u.Reboot {
		t.Fatalf("%+v", u)
	}
	if len(ran) != 2 || ran[0] != "apt-get update -q" || !strings.HasPrefix(ran[1], "apt-get -s ") {
		t.Fatalf("%v", ran)
	}
	// Counting again, after an admin installed some, asks no repository.
	ran = nil
	if u := l.CheckUpdates(context.Background(), false); u.Total != 4 || u.Problem != "" || len(ran) != 1 || !strings.HasPrefix(ran[0], "apt-get -s ") {
		t.Fatalf("%+v %v", u, ran)
	}
}

// A new kernel: Debian's linux-image-amd64 depends on a new package of
// each kernel version. A plain "upgrade" holds it back and does not list
// it, so the check missed the kernel 6.12.122 on 2026-12-21.
const upgradeSimNewKernel = `Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following NEW packages will be installed:
  linux-image-6.12.122+deb13-amd64
The following packages will be upgraded:
  libc6 linux-image-amd64
2 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.
Inst libc6 [2.41-12+deb13u5] (2.41-12+deb13u6 Debian:13.9/stable [amd64])
Inst linux-image-6.12.122+deb13-amd64 (6.12.122-1 Debian-Security:13/stable-security [amd64])
Inst linux-image-amd64 [6.12.119-1] (6.12.122-1 Debian-Security:13/stable-security [amd64])
Conf libc6 (2.41-12+deb13u6 Debian:13.9/stable [amd64])
Conf linux-image-6.12.122+deb13-amd64 (6.12.122-1 Debian-Security:13/stable-security [amd64])
Conf linux-image-amd64 (6.12.122-1 Debian-Security:13/stable-security [amd64])
`

func TestUpdatesThatNeedNewPackagesAreCounted(t *testing.T) {
	total, security, names := parseUpgrades(upgradeSimNewKernel)
	if total != 3 || security != 2 || strings.Join(names, " ") != "linux-image-6.12.122+deb13-amd64 linux-image-amd64 libc6" {
		t.Fatalf("%d %d %v", total, security, names)
	}
	// The simulation lets apt install new packages, as "apt upgrade"
	// does, but remove none: not dist-upgrade or full-upgrade. It stays
	// a simulation without the lock.
	var ran []string
	l := &Linux{SysRoot: t.TempDir(), run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return []byte(upgradeSimNewKernel), nil
	}}
	if u := l.CheckUpdates(context.Background(), false); u.Total != 3 || u.Security != 2 {
		t.Fatalf("%+v", u)
	}
	if len(ran) != 1 || ran[0] != "apt-get -s -o Debug::NoLocking=true upgrade --with-new-pkgs" {
		t.Fatalf("%q", ran)
	}
}

// The product's own repository counts with the security updates (D374):
// its releases carry its security fixes, and a run of security updates
// installs them.
func TestTheProductsUpdatesAreSecurityUpdates(t *testing.T) {
	sim := "Inst tzdata [2026a-0+deb13u1] (2026b-0+deb13u1 Debian:13.9/stable-updates [all])\n" +
		"Inst roswell-vpn-gateway [1.12.3-1] (1.13.0-1 Roswell VPN Gateway:trixie [amd64])\n"
	total, security, names := parseUpgrades(sim)
	if total != 2 || security != 1 || strings.Join(names, " ") != "roswell-vpn-gateway tzdata" {
		t.Fatalf("%d %d %v", total, security, names)
	}
}

// A new kernel makes a restart necessary: Debian writes no file for it, so
// the check compares the kernel that runs with the one the machine starts
// next (D374).
func TestANewKernelMakesARestartNecessary(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "proc/sys/kernel"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "proc/sys/kernel/osrelease"), []byte("6.12.119+deb13-amd64\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := &Linux{SysRoot: root, run: func(_ context.Context, name string, args ...string) ([]byte, error) { return nil, nil }}
	if l.CheckUpdates(context.Background(), false).Reboot {
		t.Fatal("no link: no restart")
	}
	if err := os.Symlink("boot/vmlinuz-6.12.119+deb13-amd64", filepath.Join(root, "vmlinuz")); err != nil {
		t.Fatal(err)
	}
	if l.CheckUpdates(context.Background(), false).Reboot {
		t.Fatal("the kernel that runs: no restart")
	}
	_ = os.Remove(filepath.Join(root, "vmlinuz"))
	if err := os.Symlink("boot/vmlinuz-6.12.122+deb13-amd64", filepath.Join(root, "vmlinuz")); err != nil {
		t.Fatal(err)
	}
	if !l.CheckUpdates(context.Background(), false).Reboot {
		t.Fatal("a new kernel: no restart")
	}
}

// vgwd starts the update service and the restart or the shut down of the
// gateway through systemd; it does none of the work itself (D374).
func TestUpdateAndPowerGoThroughSystemd(t *testing.T) {
	var ran []string
	l := &Linux{SysRoot: t.TempDir(), run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		if args[0] == "is-active" {
			return []byte("inactive\n"), errors.New("exit status 3")
		}
		return nil, nil
	}}
	ctx := context.Background()
	if err := l.StartUpdate(ctx); err != nil {
		t.Fatal(err)
	}
	if on, err := l.UpdateActive(ctx); on || err != nil {
		t.Fatalf("inactive is active: %v %v", on, err)
	}
	if err := l.Power(ctx, "restart"); err != nil {
		t.Fatal(err)
	}
	if err := l.Power(ctx, "shutdown"); err != nil {
		t.Fatal(err)
	}
	if err := l.Power(ctx, "halt"); err == nil {
		t.Fatal("an unknown action")
	}
	want := "systemctl start --no-block roswell-update.service\nsystemctl is-active roswell-update.service\nsystemctl reboot\nsystemctl poweroff"
	if strings.Join(ran, "\n") != want {
		t.Fatalf("ran:\n%s", strings.Join(ran, "\n"))
	}
}

// D386: when systemctl gives no clear answer (vgwd stops and its context
// ends, or systemd is busy), the state of the update service is not known.
// It is not "stopped": vgwd would then mark a run that continues as failed.
func TestUpdateActiveWithoutAClearAnswer(t *testing.T) {
	for _, c := range []struct {
		out   string
		err   error
		on    bool
		known bool
	}{
		{"active\n", nil, true, true},
		{"activating\n", errors.New("exit status 3"), true, true},
		{"deactivating\n", errors.New("exit status 3"), true, true},
		{"inactive\n", errors.New("exit status 3"), false, true},
		{"failed\n", errors.New("exit status 3"), false, true},
		{"", context.Canceled, false, false},
		{"", errors.New("signal: killed"), false, false},
		{"Failed to connect to bus: Connection refused\n", errors.New("exit status 1"), false, false},
	} {
		l := &Linux{SysRoot: t.TempDir(), run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte(c.out), c.err
		}}
		on, err := l.UpdateActive(context.Background())
		if on != c.on || (err == nil) != c.known {
			t.Errorf("%q %v: active %v, error %v; want active %v, known %v", c.out, c.err, on, err, c.on, c.known)
		}
	}
}
