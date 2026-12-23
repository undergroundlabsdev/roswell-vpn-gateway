// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
)

// Two secrets that must differ and are the same: "vgw" tells root, as it
// did before 1.12, and no answer to the API server does (D363, D365). With
// a member of a release before 1.12, which refuses them, nobody commits
// them.
func TestSameSecretsFromTheCommandLine(t *testing.T) {
	d, _, c := clusterDaemon(t)
	run, err := d.store.Running()
	if err != nil {
		t.Fatal(err)
	}
	b, err := run.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	text := string(b) + "snmp: {users: [{name: nms, auth_password: the-same-phrase, privacy_password: the-same-phrase}]}\n"
	const says = "SNMP user nms: the authentication passphrase and the privacy passphrase must be different"
	ask := func(op, text string, root bool) control.Response {
		t.Helper()
		return d.handle(control.Request{Op: op, Text: text, Root: root, By: "alice", Role: "superuser"})
	}
	told := func(r control.Response) bool { return strings.Contains(strings.Join(r.Problems, "\n"), says) }
	for _, root := range []bool{true, false} {
		if r := ask(control.OpLoad, text, root); !r.OK || told(r) != root {
			t.Errorf("load, root %v: %+v", root, r)
		}
		if r := ask(control.OpValidate, "", root); told(r) != root {
			t.Errorf("validate, root %v: %+v", root, r)
		}
	}
	// With the placeholder for one of them, as "vgw edit" has it.
	if r := ask(control.OpLoad, strings.Replace(text, "privacy_password: the-same-phrase", "privacy_password: '********'", 1), true); !told(r) {
		t.Errorf("one of them kept: %+v", r)
	}
	if r := ask(control.OpCommit, "", true); r.OK || !told(r) {
		t.Errorf("commit by root: %+v", r)
	}
	saveState(t, d, aMember())
	seen := func(release string, usedCodes bool) {
		st, _ := cluster.LoadState(d.lx.StateDir)
		info := `{"ok":true,"peer":{"release":"` + release + `","me":{"uuid":"22222222-2222-4222-8222-222222222222","name":"gw2"}`
		if usedCodes {
			info += `,"used_codes":true`
		}
		if r := c.askSeen(control.Request{Text: info + "}}"}, st); !r.OK {
			t.Fatal(r.Error)
		}
	}
	for _, release := range []string{"", "1.11.3"} {
		if release != "" {
			seen(release, false)
		}
		r := ask(control.OpCommit, "", false)
		if all := strings.Join(r.Problems, "\n"); r.OK || !told(r) || !strings.Contains(all, "gw2, of release "+release) {
			t.Errorf("with a member of release %q: %+v", release, r)
		}
	}
	// The API server is told nothing but at the commit.
	if r := ask(control.OpLoad, text, false); told(r) {
		t.Errorf("load: %+v", r)
	}
	seen("1.12.0", true)
	if r := d.locked(control.Request{Op: control.OpCommit, By: "alice"}); told(r) {
		t.Errorf("with a member of 1.12: %+v", r)
	}
}
