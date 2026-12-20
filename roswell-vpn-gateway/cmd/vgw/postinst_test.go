// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The package's postinst when dpkg's file trigger fires (D340): it asks
// "vgw restart ike --replaced --yes" where vgwd runs, and nothing where it
// does not or where vgw is not there; whatever vgw answers, the script
// ends well, so that the trigger never leaves a package half configured.
// systemctl and vgw are stand-ins that note how they were run.
func TestPostinstTriggered(t *testing.T) {
	script, err := filepath.Abs("../../packaging/postinstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name           string
		active, hasVgw bool
		vgwFails       bool
		want           string // how vgw was run, "" for not at all
	}{
		{name: "vgwd runs", active: true, hasVgw: true, want: "restart ike --replaced --yes"},
		{name: "vgw fails", active: true, hasVgw: true, vgwFails: true, want: "restart ike --replaced --yes"},
		{name: "vgwd does not run", active: false, hasVgw: true},
		{name: "no vgw", active: true, hasVgw: false},
	} {
		bin := t.TempDir()
		note := filepath.Join(t.TempDir(), "ran")
		state := "1"
		if c.active {
			state = "0"
		}
		stub := func(name, body string) {
			if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		stub("systemctl", `[ "$1 $2 $3" = "is-active --quiet roswell-vgwd.service" ] || { echo "systemctl $*" >> `+note+`.other; exit 1; }; exit `+state)
		if c.hasVgw {
			rc := "0"
			if c.vgwFails {
				rc = "1"
			}
			stub("vgw", `echo "$*" >> `+note+`; exit `+rc)
		}
		cmd := exec.Command("sh", script, "triggered", "/usr/lib/ipsec /usr/sbin/charon-systemd")
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "DPKG_MAINTSCRIPT_PACKAGE=roswell-vpn-gateway", "DPKG_MAINTSCRIPT_NAME=postinst"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("%s: the script failed: %v\n%s", c.name, err, out)
		}
		ran, _ := os.ReadFile(note)
		if strings.TrimSpace(string(ran)) != c.want {
			t.Errorf("%s: vgw run as %q", c.name, ran)
		}
		if other, err := os.ReadFile(note + ".other"); err == nil {
			t.Errorf("%s: the trigger did more than ask: %s", c.name, other)
		}
		if c.vgwFails && !strings.Contains(string(out), "the watchdog restarts them") {
			t.Errorf("%s: %s", c.name, out)
		}
	}
}
