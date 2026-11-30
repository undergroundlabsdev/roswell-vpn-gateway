// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"os"
	"path/filepath"
	"testing"

	"roswell-vpn-gateway/internal/control"
)

// Signing a peer's request, showing what was signed, revoking (D323).
func TestPKISignArgs(t *testing.T) {
	csr := filepath.Join(t.TempDir(), "asa.csr")
	if err := os.WriteFile(csr, []byte("-----BEGIN CERTIFICATE REQUEST-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	req, _, ok := pkiRequest([]string{"sign", "asa-hq", csr, "--ca", "site-ca", "--san", "asa.example.net,198.51.100.7"})
	if !ok || req.Sub != control.PKISign || req.Name != "asa-hq" || req.CA != "site-ca" || len(req.SANs) != 2 || req.PEM == "" {
		t.Errorf("sign: %+v %v", req, ok)
	}
	if _, _, ok := pkiRequest([]string{"sign", "asa-hq", csr}); ok {
		t.Error("sign with no CA was taken")
	}
	req, _, ok = pkiRequest([]string{"signed", "site-ca", "1F"})
	if !ok || req.Sub != control.PKIShow || req.CA != "site-ca" || req.Name != "1F" {
		t.Errorf("signed: %+v %v", req, ok)
	}
	req, text, ok := pkiRequest([]string{"revoke", "site-ca", "1F"})
	if !ok || req.Sub != control.PKIRevoke || req.CA != "site-ca" || req.Name != "1F" || text == "" {
		t.Errorf("revoke: %+v %v", req, ok)
	}
}
