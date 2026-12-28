// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// A command that interrupts tunnels, or deletes what no revision keeps,
// asks before it acts (D392), as "vgw update" and "vgw system restart" do.
// --yes or -y, in any place, answers the question before it is asked.
func TestCommandsThatDestroyAskFirst(t *testing.T) {
	dir := t.TempDir()
	sockets(t, filepath.Join(dir, "none.sock"), filepath.Join(dir, "none-api.sock"))
	for cmd, question := range map[string]string{
		"cluster leave":          "This gateway forgets the other member",
		"cluster resolve theirs": "The data of the other member replaces the data of this gateway",
		"cluster resolve mine":   "The data of this gateway replaces the data of the other member",
		"admin delete alice":     "The account alice and its SSH keys are deleted",
		"pki revoke site-ca 1F":  "Certificate 1F of the CA site-ca goes on the revocation list",
		"pki cert delete gw3":    "gw3 is deleted",
		"pki ca delete site-ca":  "site-ca is deleted",
		"failover release":       "The cluster addresses move to the other member",
		"cluster release":        "The cluster addresses move to the other member",
	} {
		// The answer "no": nothing is asked of the gateway, and the command says so.
		rc, out, errs := capture(t, "n\n", strings.Fields(cmd)...)
		if rc != 1 || !strings.Contains(out, question) || !strings.Contains(out, "Continue? [y/N]") || !strings.Contains(out, "Nothing was changed.") || errs != "" {
			t.Errorf("vgw %s, answered no: %d\n%s\n%s", cmd, rc, out, errs)
		}
		// No answer at all, as from a script: the same.
		if rc, out, _ = capture(t, "", strings.Fields(cmd)...); rc != 1 || !strings.Contains(out, "Nothing was changed.") {
			t.Errorf("vgw %s, no answer: %d\n%s", cmd, rc, out)
		}
		// --yes and -y, in any place: no question; the command goes on to
		// the gateway, which is not there in this test.
		for _, yes := range []string{cmd + " --yes", cmd + " -y", strings.Replace(cmd, " ", " --yes ", 1)} {
			rc, out, errs = capture(t, "", strings.Fields(yes)...)
			if rc == 2 || strings.Contains(out, "Continue?") || errs == "" {
				t.Errorf("vgw %s: %d, asked %v\n%s\n%s", yes, rc, strings.Contains(out, "Continue?"), out, errs)
			}
		}
	}
	// The import of a bundle asked already; it takes the option in any place now.
	for _, cmd := range []string{"bundle import /nonexistent/b.bundle --yes", "bundle --yes import /nonexistent/b.bundle", "bundle import -y /nonexistent/b.bundle"} {
		if rc, _, _ := capture(t, "", strings.Fields(cmd)...); rc == 2 {
			t.Errorf("vgw %s is refused as a mistake", cmd)
		}
	}
	// The help shows the option.
	for _, want := range []string{"vgw cluster leave [--yes]", "vgw cluster resolve mine|theirs [--yes]", "vgw admin delete <name> [--yes]", "vgw pki revoke <ca> <serial> [--yes]",
		"vgw pki cert|peer|ca|trust delete <name> [--yes]", "vgw cluster release [--yes]", "vgw discard [--yes]"} {
		if !strings.Contains(usage, "  "+want) {
			t.Errorf("the help lacks %q", want)
		}
	}
}
