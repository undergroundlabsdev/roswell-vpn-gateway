// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"os"
	"strings"
	"time"
)

// Updates is what the operating system's package manager says is waiting
// (D287). The gateway runs the operating system's strongSwan, routing
// daemon and kernel (D268): their fixes arrive as updates of the operating
// system, which an admin installs. The product installs none.
type Updates struct {
	// Checked is when the package lists were last refreshed with success.
	Checked time.Time
	// Total and Security count the packages with a newer version and the
	// new packages that they need (a new kernel); the security ones come
	// from the distribution's security repository.
	Total, Security int
	// Packages names them, the security ones first.
	Packages []string
	// Reboot: an installed update needs a restart of the machine.
	Reboot bool
	// Problem says why the lists could not be refreshed; the counts are
	// then of the lists there were.
	Problem string
}

// CheckUpdates counts what is waiting, after refreshing the package lists
// when refresh is set. Nothing is installed.
func (l *Linux) CheckUpdates(ctx context.Context, refresh bool) Updates {
	var u Updates
	c, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if refresh {
		if out, err := l.run(c, "apt-get", "update", "-q"); err != nil {
			u.Problem = "the gateway cannot refresh the package lists: " + lastLine(string(out), err)
		} else {
			u.Checked = time.Now()
		}
	}
	// A simulation: it reads the lists and changes nothing.
	// --with-new-pkgs: an update that needs a new package, as a new kernel
	// does (linux-image-amd64 depends on a new linux-image-6.12.x), is
	// counted too; a plain "upgrade" holds it back and does not list it.
	// It is what "apt upgrade", the command the admin is told to use,
	// installs. It still removes no package (not dist-upgrade).
	out, err := l.run(c, "apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade", "--with-new-pkgs")
	if err != nil {
		if u.Problem == "" {
			u.Problem = "the gateway cannot find the waiting updates: " + lastLine(string(out), err)
		}
		return u
	}
	u.Total, u.Security, u.Packages = parseUpgrades(string(out))
	if _, err := os.Stat(l.path("run/reboot-required")); err == nil {
		u.Reboot = true
	}
	return u
}

func lastLine(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if s := strings.TrimSpace(lines[len(lines)-1]); s != "" {
		return s
	}
	return err.Error()
}

// parseUpgrades reads the simulation of an upgrade: one line "Inst name
// [old] (new origin ...)" per package that would be installed, without
// "[old]" for a package that is new.
func parseUpgrades(out string) (total, security int, packages []string) {
	var sec, other []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "Inst" {
			continue
		}
		total++
		if strings.Contains(line, "Debian-Security") || strings.Contains(line, "-security") {
			security++
			sec = append(sec, f[1])
		} else {
			other = append(other, f[1])
		}
	}
	return total, security, append(sec, other...)
}
