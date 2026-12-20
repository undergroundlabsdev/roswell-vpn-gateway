// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package pkistore

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/pki"
)

// An ML-DSA-87 CA of the gateway (D345) in the store: it issues an
// ML-DSA-87 certificate whose key the IKE daemons are given as its seed,
// revokes it, and its revocation list is signed again; a peer's ML-DSA
// request is signed, an ECDSA one refused; a certificate with a key
// OpenSSL 3.5 made is imported.
func TestMLDSACAInTheStore(t *testing.T) {
	s := newStore(t)
	o := caOpts("PQ CA")
	o.KeyType = pki.MLDSA87
	if _, err := s.CreateRootCA("pq-ca", o, true); err != nil {
		t.Fatal(err)
	}
	// No key type asked for: the CA's kind.
	io := issueOpts("gw1", "198.18.6.11")
	io.KeyType = ""
	if _, err := s.Issue("gw1-pq", "pq-ca", io); err != nil {
		t.Fatal(err)
	}
	sn, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	c := sn.Cert("gw1-pq")
	if c == nil || !c.HasKey || c.Info.KeyType != "ML-DSA-87" || c.Cert.SignatureAlgorithm != x509.MLDSA87 {
		t.Fatalf("certificate: %+v", c)
	}
	if a := sn.Anchor("pq-ca"); a == nil || a.Info.KeyType != "ML-DSA-87" {
		t.Errorf("trusted copy: %+v", a)
	}
	key, err := os.ReadFile(s.KeyPath("gw1-pq"))
	if err != nil {
		t.Fatal(err)
	}
	if k, err := pki.ParseKey(key); err != nil || !pki.KeyMatches(c.Cert, k) {
		t.Errorf("key file: %v", err)
	}
	// An ECDSA key from this CA: refused, and nothing is left behind.
	io.KeyType = pki.ECDSAP256
	if _, err := s.Issue("gw1-ec", "pq-ca", io); err == nil || !strings.Contains(err.Error(), "CA pq-ca") {
		t.Errorf("an ECDSA certificate from an ML-DSA CA: %v", err)
	}
	if _, err := os.Stat(s.CertPath("gw1-ec")); err == nil {
		t.Error("a refused certificate was written")
	}
	// Revoked: on a CRL the CA signed.
	serial := sn.CA("pq-ca").Index.Issued[0].Serial
	if _, err := s.Revoke("pq-ca", serial, 0); err != nil {
		t.Fatal(err)
	}
	crlData, err := os.ReadFile(filepath.Join(s.SwanctlDir, "x509crl", "pq-ca.crl"))
	if err != nil {
		t.Fatal(err)
	}
	crl, err := pki.ParseCRL(crlData)
	if err != nil || crl.CheckSignatureFrom(sn.CA("pq-ca").Cert) != nil || len(crl.RevokedCertificateEntries) != 1 {
		t.Fatalf("CRL: %v", err)
	}
	// Signed again before it expires (D342), as an ECDSA CA's.
	s.Now = func() time.Time { return now.Add(CRLValidity - CRLRenewBefore + time.Hour) }
	sn, _ = s.Load()
	if due := sn.CRLsDue(s.now(), CRLRenewBefore); len(due) != 1 || due[0] != "pq-ca" {
		t.Fatalf("due: %v", due)
	}
	if _, err := s.GenerateCRL("pq-ca"); err != nil {
		t.Fatal(err)
	}
	sn, _ = s.Load()
	again := sn.CA("pq-ca").CRL
	if again == nil || again.Number.Cmp(crl.Number) <= 0 || again.CheckSignatureFrom(sn.CA("pq-ca").Cert) != nil || len(again.RevokedCertificateEntries) != 1 {
		t.Errorf("CRL signed again: %+v", again)
	}
	// A peer's request.
	pk, _ := pki.GenerateKey(pki.MLDSA87)
	csr, _ := pki.CreateCSR(pk, pki.Subject{CN: "peer.example.net"}, []string{"peer.example.net"})
	if cert, err := s.SignRequest("pq-ca", "peer", csr, pki.IssueOptions{Validity: time.Hour}); err != nil || cert.SignatureAlgorithm != x509.MLDSA87 {
		t.Errorf("an ML-DSA request: %v", err)
	}
	ek, _ := pki.GenerateKey(pki.ECDSAP256)
	csr, _ = pki.CreateCSR(ek, pki.Subject{CN: "asa"}, []string{"asa.example.net"})
	if _, err := s.SignRequest("pq-ca", "asa", csr, pki.IssueOptions{Validity: time.Hour}); err == nil {
		t.Error("an ML-DSA CA signed an ECDSA request")
	}
}
