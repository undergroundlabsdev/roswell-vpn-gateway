// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package pkistore

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/pki"
)

// F26 (D361): an import never takes a revocation back. An older CRL, one
// past its next update, a delta, and one for a CA of the gateway itself
// are refused, and the stored one stays.
func TestAnOldCRLIsRefused(t *testing.T) {
	s := newStore(t)
	ca, key, err := pki.NewRootCA(caOpts("Partner"), now.Add(-100*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportAnchor("partner", pki.CertPEM(ca)); err != nil {
		t.Fatal(err)
	}
	const day = 24 * time.Hour
	list := func(number int64, from, until time.Time, serials ...int64) []byte {
		t.Helper()
		var rev []pki.Revoked
		for _, n := range serials {
			rev = append(rev, pki.Revoked{Serial: big.NewInt(n), At: from})
		}
		b, err := pki.CRL(ca, key, rev, number, from, until)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	stored := func() int {
		sn, _ := s.Load()
		if a := sn.Anchor("partner"); a.CRL != nil {
			return len(a.CRL.RevokedCertificateEntries)
		}
		return -1
	}
	good := list(7, now.Add(-day), now.Add(30*day), 41, 42)
	// Out of date, with none stored yet.
	if _, err := s.ImportCRL("partner", list(1, now.Add(-30*day), now.Add(-day))); err == nil {
		t.Error("a CRL past its next update was taken")
	}
	if _, err := s.ImportCRL("partner", good); err != nil {
		t.Fatal(err)
	}
	// The same again is no harm.
	if _, err := s.ImportCRL("partner", good); err != nil {
		t.Errorf("the same CRL again: %v", err)
	}
	// A delta of the CA's own lists only what changed.
	ind, _ := asn1.Marshal(7)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(8), ThisUpdate: now, NextUpdate: now.Add(day),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: ind}}}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	for what, b := range map[string][]byte{
		"a lower number":                   list(6, now.Add(-2*day), now.Add(30*day), 41),
		"a lower number with a later date": list(6, now, now.Add(30*day), 41),
		"the same number, an earlier date": list(7, now.Add(-2*day), now.Add(30*day), 41),
		"a newer one that is out of date":  list(8, now.Add(-3*day), now.Add(-day), 41),
		"a delta":                          pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}),
	} {
		if _, err := s.ImportCRL("partner", b); err == nil {
			t.Errorf("%s was taken", what)
		}
		if n := stored(); n != 2 {
			t.Errorf("%s: the stored CRL has %d entries now", what, n)
		}
	}
	// The next one, with one more.
	if _, err := s.ImportCRL("partner", list(8, now, now.Add(30*day), 41, 42, 43)); err != nil || stored() != 3 {
		t.Errorf("the next CRL: %v, %d entries", err, stored())
	}
}

// The CRL of one of the gateway's own CAs is the gateway's to sign: an old
// one of its own does not come back in through an import.
func TestNoCRLImportForAnOwnCA(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateRootCA("ca", caOpts("Ours"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Issue("peer", "ca", issueOpts("peer")); err != nil {
		t.Fatal(err)
	}
	sn, _ := s.Load()
	_, key, _, err := s.caKey("ca")
	if err != nil {
		t.Fatal(err)
	}
	old, err := pki.CRL(sn.CA("ca").Cert, key, nil, 1000, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Revoke("ca", sn.CA("ca").Index.Issued[0].Serial, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportCRL("ca", old); err == nil {
		t.Error("a CRL was imported for a CA of the gateway")
	}
	sn, _ = s.Load()
	if n := len(sn.Anchor("ca").CRL.RevokedCertificateEntries); n != 1 {
		t.Errorf("the CRL in force lists %d certificates", n)
	}
}
