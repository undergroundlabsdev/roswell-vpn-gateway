// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/control"
)

// Who a commit is noted as made by (D318): the admin the API server
// names, the user of "vgw", or root.
func TestCommitter(t *testing.T) {
	for _, c := range []struct {
		req  control.Request
		want string
	}{
		{control.Request{By: "alice"}, "alice"},
		{control.Request{Root: true, By: "admin (vgw)"}, "admin (vgw)"},
		{control.Request{Root: true}, "root (vgw)"},
		{control.Request{}, "unknown"},
	} {
		if got := committer(c.req); got != c.want {
			t.Errorf("%+v: %q, want %q", c.req, got, c.want)
		}
	}
}

// A configuration from the other member is noted with who made it there.
func TestTakenBy(t *testing.T) {
	dir := t.TempDir()
	if got := takenBy(dir, "alice"); got != "alice, on the other member" {
		t.Errorf("%q", got)
	}
	if got := takenBy(dir, ""); got != "the other member" {
		t.Errorf("%q", got)
	}
}

// What vgwd does for an admin is an audit line (D319): who, then what,
// on one line.
func TestAuditLine(t *testing.T) {
	if got := auditLine(control.Request{By: "alice"}, "commit: done"); got != "audit: alice: commit: done" {
		t.Errorf("%q", got)
	}
	if got := auditLine(control.Request{Root: true}, "pki import-trust x\ny"); got != "audit: root (vgw): pki import-trust x?y" {
		t.Errorf("%q", got)
	}
}

// What is recorded, and how it ended.
func TestAuditWhat(t *testing.T) {
	for _, c := range []struct {
		req  control.Request
		want string
	}{
		{control.Request{Op: control.OpCommit}, "commit"},
		{control.Request{Op: control.OpPKI, Sub: control.PKIList}, ""},
		{control.Request{Op: control.OpPKI, Sub: control.PKIImportTrust, Name: "cp-ca"}, "pki import-trust cp-ca"},
		{control.Request{Op: control.OpPKI, Sub: control.PKISign, CA: "site-ca", Name: "asa-hq"}, "pki sign asa-hq, CA site-ca"},
		{control.Request{Op: control.OpPKI, Sub: control.PKIRevoke, CA: "site-ca", Name: "1F"}, "pki revoke 1F, CA site-ca"},
		{control.Request{Op: control.OpBundle, Sub: "export-data"}, "gateway bundle export"},
		{control.Request{Op: control.OpBundle, Sub: "show-data"}, ""},
		{control.Request{Op: control.OpShow, Which: "running"}, ""},
		{control.Request{Op: control.OpLoad}, ""},
		// The API server says at every login that one happened: no line.
		{control.Request{Op: control.OpConfirm, Sub: control.ConfirmConversion}, ""},
	} {
		if got := auditWhat(c.req); got != c.want {
			t.Errorf("%+v: %q, want %q", c.req, got, c.want)
		}
	}
	if got := auditOutcome(control.Response{Error: "no\nmore"}); got != "failed: no" {
		t.Errorf("%q", got)
	}
	if got := auditOutcome(control.Response{OK: true}); got != "done" {
		t.Errorf("%q", got)
	}
}

// The names that get a Linux account for SSH (D321, D322): superusers
// whose names a Linux account can have; admins none.
func TestLoginNames(t *testing.T) {
	data := []byte(`[{"name":"alice","role":"admin"},{"name":"root2","role":"superuser"},{"name":"bob","role":"superuser"},{"name":"oscar","role":"operator"},{"name":"dora@lab.test","role":"superuser"},{"name":"ro","role":"read-only"}]`)
	if got, ok := loginNames(data); !ok || strings.Join(got, ",") != "bob,root2" {
		t.Errorf("%s %v", got, ok)
	}
	// A report that cannot be read changes nothing: no account is shut.
	if _, ok := loginNames([]byte("not json")); ok {
		t.Error("an unreadable report was taken as no accounts")
	}
}
