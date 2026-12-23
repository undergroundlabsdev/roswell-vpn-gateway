// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"errors"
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
