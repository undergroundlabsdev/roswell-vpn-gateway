// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/pkistore"
)

// F46 (D363): nothing in a certificate writes a line of the list, or to
// root's terminal. What is made here has no such name; what is imported is
// listed without.
func TestAListOfThePKIHasOneLineForEach(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, _ := crlDaemon(t, &at)
	const evil = "x\ntrusted CA   good-ca   CN=Good CA\x1b[1A\x1b[2K"
	if r := d.handlePKI(control.Request{Sub: control.PKICACreate, Name: "vpn-ca"}); !r.OK {
		t.Fatal(r.Error)
	}
	for what, req := range map[string]control.Request{"a CA": {Sub: control.PKICACreate, Name: "a", CN: evil}, "a certificate": {Sub: control.PKIIssue, Name: "b", CA: "vpn-ca", CN: evil},
		"a certificate's names": {Sub: control.PKIIssue, Name: "c", CA: "vpn-ca", SANs: []string{"ok.example", evil}}} {
		req.Root = true
		if r := d.handlePKI(req); r.OK || !strings.Contains(r.Error, "characters that a name cannot have") || strings.ContainsAny(r.Error, "\n\x1b") {
			t.Errorf("%s: %+v", what, r)
		}
	}
	// A CA made elsewhere, as an admin may import one.
	ca, _, err := pki.NewRootCA(pki.CAOptions{Subject: pki.Subject{CN: evil}, KeyType: pki.ECDSAP256, Validity: 24 * time.Hour}, at)
	if err != nil {
		t.Fatal(err)
	}
	if r := d.handlePKI(control.Request{Sub: control.PKIImportTrust, Name: "theirs", PEM: string(pki.CertPEM(ca))}); !r.OK {
		t.Fatal(r.Error)
	}
	r := d.handlePKI(control.Request{Sub: control.PKIList})
	lines := len(r.PKI)
	for _, it := range r.PKI {
		lines += len(it.Certs)
	}
	if n := strings.Count(r.Text, "\n"); strings.Contains(r.Text, "\x1b") || strings.Contains(r.Text, "\ntrusted CA   good-ca") || n != lines {
		t.Errorf("%d lines, not %d:\n%q", n, lines, r.Text)
	}
	for _, it := range r.PKI {
		if strings.ContainsAny(it.Subject, "\n\x1b") {
			t.Errorf("%q", it.Subject)
		}
	}
}

// F43 (D363): the name of LDAP's trusted CA in the candidate, which nothing
// has checked yet, is looked up in the PKI, and is no path to a file.
func TestLDAPsTrustedCAIsNoPath(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, _ := crlDaemon(t, &at)
	dir := d.lx.StateDir
	if r := d.handlePKI(control.Request{Sub: control.PKICACreate, Name: "corp-ca"}); !r.OK {
		t.Fatal(r.Error)
	}
	if err := os.WriteFile(filepath.Join(dir, "secret.pem"), []byte("root's alone"), 0o600); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(filepath.Dir(d.pki.AnchorPath("x")), filepath.Join(dir, "secret"))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(ca string) control.Response {
		c, err := config.Parse([]byte(crlCfg + strings.Replace(ldapCfg, "TRUSTED", ca, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if ca != "corp-ca" {
			if ps := c.Validate(); !strings.Contains(strings.ReplaceAll(strings.Join(problemsOf(ps), "\n"), "\\", ""), "is not the name of a trusted CA") {
				t.Errorf("%q passes the check: %v", ca, ps)
			}
		}
		if err := d.store.SetCandidate(c); err != nil {
			t.Fatal(err)
		}
		return d.opAdminAuth(control.Request{Which: "candidate"}, &localstate.State{})
	}
	// The check of the configuration and the store have the same names.
	for _, n := range []string{"corp-ca", "Corp_CA-2", "a.b", "1", "corp-ca-chain1"} {
		if c, _ := config.Parse([]byte(crlCfg + strings.Replace(ldapCfg, "TRUSTED", `"`+n+`"`, 1))); !pkistore.SafeName(n) || strings.Contains(strings.Join(problemsOf(c.Validate()), "\n"), "is not the name of a trusted CA") {
			t.Errorf("%q", n)
		}
	}
	if r := ask("corp-ca"); !r.OK {
		t.Errorf("a trusted CA: %+v", r)
	}
	if r := ask(rel); r.OK || strings.Contains(r.Text, "root's alone") {
		t.Errorf("a path: %+v", r)
	}
}

func problemsOf(ps []config.Problem) (out []string) {
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}
