// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/osupdate"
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
	// Debian writes no file for a new kernel: the one the machine starts
	// next is not the one that runs (D374).
	if osupdate.KernelPending(l.SysRoot) != "" {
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
		// The product's own repository too (D374): its releases carry its
		// security fixes, and a run of security updates installs them.
		if strings.Contains(line, "Debian-Security") || strings.Contains(line, "-security") || strings.Contains(line, " Roswell VPN Gateway:") {
			security++
			sec = append(sec, f[1])
		} else {
			other = append(other, f[1])
		}
	}
	return total, security, append(sec, other...)
}

// StartUpdate asks systemd to start the service that installs the updates
// (D374), and does not wait for it: the run is in its own unit, outside
// vgwd's profile and sandbox, as apt and dpkg need.
func (l *Linux) StartUpdate(ctx context.Context) error {
	out, err := l.run(ctx, "systemctl", "start", "--no-block", osupdate.Unit)
	if err != nil {
		return fmt.Errorf("the update service could not start: %s", lastLine(string(out), err))
	}
	return nil
}

// UpdateActive reports whether the update service runs. An error: the
// answer is not known (D386), as when the context ended and systemctl was
// stopped, or systemd did not answer; that is not "stopped".
func (l *Linux) UpdateActive(ctx context.Context) (bool, error) {
	// A oneshot service is "activating" while it runs; is-active then
	// ends with a status that is not 0.
	out, err := l.run(ctx, "systemctl", "is-active", osupdate.Unit)
	switch s := strings.TrimSpace(string(out)); s {
	case "active", "activating", "deactivating", "reloading":
		return true, nil
	case "inactive", "failed":
		return false, nil
	default:
		if err == nil {
			err = fmt.Errorf("unknown state %q", s)
		}
		return false, fmt.Errorf("the state of %s is not known: %s", osupdate.Unit, lastLine(string(out), err))
	}
}

// Power restarts ("restart") or shuts down ("shutdown") the machine through
// systemd, which stops every service in order (D374).
func (l *Linux) Power(ctx context.Context, action string) error {
	verb := map[string]string{"restart": "reboot", "shutdown": "poweroff"}[action]
	if verb == "" {
		return fmt.Errorf("unknown action %q", action)
	}
	if out, err := l.run(ctx, "systemctl", verb); err != nil {
		return fmt.Errorf("systemctl %s: %s", verb, lastLine(string(out), err))
	}
	return nil
}

// BootID names this boot of the machine.
func (l *Linux) BootID() string {
	b, err := os.ReadFile(l.path("proc/sys/kernel/random/boot_id"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
