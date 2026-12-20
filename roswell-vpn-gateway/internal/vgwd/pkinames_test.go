// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// The name of a new certificate or CA keeps one rule, told in one way,
// whatever makes it; "gw.example" passed the first check and failed the
// second, with other words (D362). What is there is found by its name.
func TestOneRuleForPKINames(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, _ := crlDaemon(t, &at)
	said := map[string]bool{}
	for _, sub := range []string{control.PKICACreate, control.PKIIssue, control.PKISign, control.PKIImportCert, control.PKIImportPeer, control.PKIImportTrust} {
		for _, name := range []string{"gw.example", "1st", "_x", "a b", "../x", strings.Repeat("a", 33)} {
			r := d.handlePKI(control.Request{Sub: sub, Name: name, CA: "site-ca"})
			if r.OK || !strings.Contains(r.Error, "starts with a letter") {
				t.Errorf("%s %q: %v %q", sub, name, r.OK, r.Error)
			}
			_, rule, _ := strings.Cut(r.Error, "\" ")
			said[rule] = true
		}
	}
	if len(said) != 1 {
		t.Errorf("said in %d ways: %v", len(said), said)
	}
	for _, sub := range []string{control.PKIShow, control.PKIRevoke, control.PKIRenewCRL, control.PKIImportCRL} {
		if r := d.handlePKI(control.Request{Sub: sub, Name: "../../etc/passwd", CA: ""}); r.OK || strings.Contains(r.Error, "starts with a letter") {
			t.Errorf("%s of a path: %v %q", sub, r.OK, r.Error)
		}
	}
	if r := d.handlePKI(control.Request{Sub: control.PKIIssue, Name: "ok", CA: "../x"}); r.OK || !strings.Contains(r.Error, "there is no CA") {
		t.Errorf("a CA that is a path: %q", r.Error)
	}
}

const syslogCfg = `
syslog:
  enabled: ENABLED
  servers:
    - {address: log.example, trusted_ca: log-ca}
    - {address: 192.0.2.9, transport: udp}
`

// A trusted CA that remote syslog or LDAP authentication uses is not
// deleted, and what uses it is said as what it is (D362).
func TestATrustedCAInUseIsNotDeleted(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, _ := crlDaemon(t, &at)
	if r := d.handlePKI(control.Request{Sub: control.PKICACreate, Name: "log-ca"}); !r.OK {
		t.Fatal(r.Error)
	}
	put := func(text string) {
		t.Helper()
		c, err := config.Parse([]byte(crlCfg + text))
		if err != nil {
			t.Fatal(err)
		}
		if err := d.store.Promote(c, at, "test"); err != nil {
			t.Fatal(err)
		}
	}
	for _, enabled := range []string{"true", "false"} {
		put(strings.Replace(syslogCfg, "ENABLED", enabled, 1) + strings.Replace(ldapCfg, "TRUSTED", "log-ca", 1))
		r := d.handlePKI(control.Request{Sub: control.PKIDelete, Which: control.PKIKindCA, Name: "log-ca"})
		if want := "log-ca is in use by LDAP authentication, and by remote syslog (server log.example)"; r.OK || r.Error != want {
			t.Errorf("enabled %s: %v %q, want %q", enabled, r.OK, r.Error, want)
		}
	}
	put("")
	if r := d.handlePKI(control.Request{Sub: control.PKIDelete, Which: control.PKIKindCA, Name: "log-ca"}); !r.OK {
		t.Errorf("not in use: %q", r.Error)
	}
}
