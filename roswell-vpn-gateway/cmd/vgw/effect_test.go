// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"strings"
	"testing"
)

// A command that changes something ends with one of two fixed lines (D392):
// the change is in the candidate and waits for a commit, or it occurred
// immediately. The name of a command does not say which, and "set" is
// both. A command that reads ends with neither.
func TestCommandsSayWhenTheirChangeTakesEffect(t *testing.T) {
	for cmd, want := range map[string]string{
		"load new.yaml":                  lineCandidate,
		"load revision 20260115T102031Z": lineCandidate,
		"edit":                           lineCandidate,
		"web certificate set --classical web-gw1": lineCandidate,
		"label set OUT-0001 enp2s0":               lineLabel,
		"label set IN-0003 enp3s0.110":            lineLabel,
		"label set Mgmt-02 enp4s0":                lineNow,
		"label clear IN-0003":                     lineNow,
		"vlan add enp3s0 110":                     lineNow,
		"vlan delete enp3s0.110":                  lineNow,
		"pki ca create site-ca":                   lineNow,
		"pki cert issue gw1 --ca site-ca":         lineNow,
		"pki revoke site-ca 4":                    lineNow,
		"pki cert delete gw1-old":                 lineNow,
		"admin create alice --role admin":         lineNow,
		"admin password alice":                    lineNow,
		"admin key add alice":                     lineNow,
		"cluster leave":                           lineNow,
		"cluster resolve mine":                    lineNow,
		"rehome":                                  lineNow,
		"failover release":                        lineNow,
		"backup run":                              lineNow,
		"alerts test":                             lineNow,
		"restart ike":                             lineNow,
		"bundle import gw.bundle":                 lineNow,
		// These say it themselves, or change nothing.
		"commit": "", "discard": "", "confirm": "", "validate": "", "show status": "", "show changes": "", "pki list": "", "pki cert show gw1": "",
		"pki signed site-ca 3": "", "admin list": "", "admin key list": "", "admin key check": "", "cluster": "", "cluster status": "",
		"backup status": "", "backup test": "", "alerts status": "", "bundle export gw.bundle": "", "bundle show gw.bundle": "",
		"ping 192.0.2.1": "", "version": "", "help": "", "web certificate": "",
		// They start something that goes on, and say how to see it.
		"update": "", "update check": "", "system restart": "", "system shutdown": "", "cluster establish": "", "cluster join 192.0.2.11 AB:CD": "",
	} {
		if got := effectLine(strings.Fields(cmd)); got != want {
			t.Errorf("vgw %s ends with %q, want %q", cmd, got, want)
		}
	}
	if lineCandidate != "This change is in the candidate. To use it: vgw commit" || lineNow != "This change occurred immediately. It is not part of a commit." ||
		lineLabel != "The label is set. The gateway uses it at the next commit: vgw commit" {
		t.Errorf("the fixed lines: %q, %q, %q", lineCandidate, lineNow, lineLabel)
	}
	// The help says it for each group that changes something.
	for _, want := range []string{"\nConfiguration (change the candidate, then commit it)\n", "\nInterfaces (a label of a data interface: at the next commit. The rest: immediately)\n",
		"\nUsers (the accounts of the admins, for the web interface and SSH. Immediately)\n", "\nMaintenance (immediately)\n"} {
		if !strings.Contains(usage, want) {
			t.Errorf("the help lacks the heading %q", strings.TrimSpace(want))
		}
	}
	for _, head := range []string{"\nCertificates (", "\nCluster ("} {
		_, rest, _ := strings.Cut(usage, head)
		if line, _, _ := strings.Cut(rest, "\n"); !strings.Contains(line, "mmediately") {
			t.Errorf("the heading %q does not say when its commands take effect: %s", strings.TrimSpace(head), line)
		}
	}
}
