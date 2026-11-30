// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"roswell-vpn-gateway/internal/safefile"
)

// The Linux accounts of the gateway's superusers (D322; admins until 1.6.0), for SSH
// (D321). sshd needs an account to log a name in; the password is the
// gateway's, checked through PAM, so the account has none of its own.

// LoginGroup is the group whose members sudo lets do root's work.
const LoginGroup = "roswell-admins"

// loginsFile lists the accounts the sync made: no other is ever touched.
const loginsFile = "os-accounts.json"

var linuxName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// LinuxName reports whether a name can be a Linux account's.
func LinuxName(name string) bool { return linuxName.MatchString(name) }

func (l *Linux) loginsMade() map[string]bool {
	made := map[string]bool{}
	b, err := os.ReadFile(filepath.Join(l.StateDir, loginsFile))
	if err == nil {
		var names []string
		if json.Unmarshal(b, &names) == nil {
			for _, n := range names {
				made[n] = true
			}
		}
	}
	return made
}

func (l *Linux) saveLogins(made map[string]bool) error {
	var names []string
	for n := range made {
		names = append(names, n)
	}
	sort.Strings(names)
	b, _ := json.Marshal(names)
	return safefile.Write(filepath.Join(l.StateDir, loginsFile), b, 0o600)
}

// SyncLogins makes a Linux account for each name wanted, once, and shuts
// those it made that are no longer wanted: no shell, out of the group. An
// account it did not make (the setup wizard's admin, D311) it leaves as it
// is.
func (l *Linux) SyncLogins(ctx context.Context, wanted []string) error {
	made := l.loginsMade()
	want := map[string]bool{}
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	sort.Strings(wanted)
	for _, n := range wanted {
		if !LinuxName(n) {
			continue
		}
		want[n] = true
		_, err := l.run(ctx, "id", "-u", "--", n)
		switch {
		case err != nil:
			if _, err := l.run(ctx, "useradd", "--create-home", "--shell", "/bin/bash", "--groups", LoginGroup, "--password", "*",
				"--comment", "Roswell VPN Gateway admin", n); err != nil {
				keep(fmt.Errorf("the account %s could not be made: %w", n, err))
				continue
			}
			made[n] = true
		case made[n]:
			_, err := l.run(ctx, "usermod", "--shell", "/bin/bash", "--append", "--groups", LoginGroup, n)
			keep(err)
		}
	}
	var gone []string
	for n := range made {
		if !want[n] {
			gone = append(gone, n)
		}
	}
	sort.Strings(gone)
	for _, n := range gone {
		if _, err := l.run(ctx, "usermod", "--shell", "/usr/sbin/nologin", n); err != nil {
			keep(err)
			continue
		}
		_, _ = l.run(ctx, "gpasswd", "--delete", n, LoginGroup)
	}
	keep(l.saveLogins(made))
	return firstErr
}
