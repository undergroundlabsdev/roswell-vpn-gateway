// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/control"
)

// Signing a peer's request, showing what was signed, revoking (D323).
func TestPKISignArgs(t *testing.T) {
	csr := filepath.Join(t.TempDir(), "asa.csr")
	if err := os.WriteFile(csr, []byte("-----BEGIN CERTIFICATE REQUEST-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	req, _, err := pkiRequest([]string{"sign", "asa-hq", csr, "--ca", "site-ca", "--san", "asa.example.net,198.51.100.7"})
	if err != nil || req.Sub != control.PKISign || req.Name != "asa-hq" || req.CA != "site-ca" || len(req.SANs) != 2 || req.PEM == "" {
		t.Errorf("sign: %+v %v", req, err)
	}
	if _, _, err := pkiRequest([]string{"sign", "asa-hq", csr}); err == nil {
		t.Error("sign with no CA was taken")
	}
	req, _, err = pkiRequest([]string{"signed", "site-ca", "1F"})
	if err != nil || req.Sub != control.PKIShow || req.CA != "site-ca" || req.Name != "1F" {
		t.Errorf("signed: %+v %v", req, err)
	}
	req, text, err := pkiRequest([]string{"revoke", "site-ca", "1F"})
	if err != nil || req.Sub != control.PKIRevoke || req.CA != "site-ca" || req.Name != "1F" || text == "" {
		t.Errorf("revoke: %+v %v", req, err)
	}
}

// The key's type where a CA or a certificate is made, and nowhere else
// (D345).
func TestPKIKeyArgs(t *testing.T) {
	req, _, err := pkiRequest([]string{"ca", "create", "pq-ca", "--key", "mldsa87", "--cn", "PQ CA"})
	if err != nil || req.Sub != control.PKICACreate || req.KeyType != "mldsa87" || req.CN != "PQ CA" {
		t.Errorf("ca create: %+v %v", req, err)
	}
	req, _, err = pkiRequest([]string{"cert", "issue", "gw-pq", "--ca", "pq-ca", "--key", "mldsa87"})
	if err != nil || req.Sub != control.PKIIssue || req.KeyType != "mldsa87" || req.CA != "pq-ca" {
		t.Errorf("cert issue: %+v %v", req, err)
	}
	req, _, err = pkiRequest([]string{"cert", "issue", "gw-pq65", "--ca", "pq-ca", "--key", "mldsa65"})
	if err != nil || req.Sub != control.PKIIssue || req.KeyType != "mldsa65" {
		t.Errorf("cert issue mldsa65: %+v %v", req, err)
	}
	req, _, err = pkiRequest([]string{"cert", "issue", "gw-ec", "--ca", "site-ca"})
	if err != nil || req.KeyType != "" {
		t.Errorf("cert issue without a key type: %+v %v", req, err)
	}
	csr := filepath.Join(t.TempDir(), "asa.csr")
	if err := os.WriteFile(csr, []byte("-----BEGIN CERTIFICATE REQUEST-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pkiRequest([]string{"sign", "asa-hq", csr, "--ca", "site-ca", "--key", "mldsa87"}); err == nil {
		t.Error("sign took a key type: the request's key is the peer's")
	}
}

// A CA's revocation list signed again now (D342).
func TestPKICRLRenewArgs(t *testing.T) {
	req, _, err := pkiRequest([]string{"crl", "renew", "site-ca"})
	if err != nil || req.Sub != control.PKIRenewCRL || req.Name != "site-ca" {
		t.Errorf("crl renew: %+v %v", req, err)
	}
	if _, _, err := pkiRequest([]string{"crl", "renew"}); err == nil {
		t.Error("crl renew with no CA was taken")
	}
}

// An option a command does not have is refused by its name, not passed by:
// "vgw pki ca create --san" made a CA without the names (D362). A file that
// cannot be read is said alone, without the usage text.
func TestPKIOptionsThatDoNothing(t *testing.T) {
	csr := filepath.Join(t.TempDir(), "asa.csr")
	if err := os.WriteFile(csr, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"ca", "create", "a", "--ca", "b"}, "no option --ca"},
		{[]string{"ca", "create", "a", "--san", "b"}, "no option --san"},
		{[]string{"sign", "a", csr, "--ca", "b", "--cn", "c"}, "no option --cn"},
		{[]string{"cert", "issue", "a", "--ca", "b", "--yes", "c"}, "no option --yes"},
		{[]string{"cert", "issue", "a", "--ca"}, "--ca must have a value"},
		{[]string{"cert", "issue", "a"}, "--ca <ca>"},
		{[]string{"peer", "import", "a", csr + ".gone"}, csr + ".gone"},
		{[]string{"cert", "import", "a", csr, csr + ".gone"}, csr + ".gone"},
		{[]string{"sign", "a", csr + ".gone", "--ca", "b"}, csr + ".gone"},
	} {
		if _, _, err := pkiRequest(c.args); err == nil || errors.Is(err, errUsage) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v", c.args, err)
		}
	}
	if _, _, err := pkiRequest([]string{"nonsense"}); !errors.Is(err, errUsage) {
		t.Errorf("no such command: %v", err)
	}
}
