// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package pkistore

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/pki"
)

// A peer that is not a Roswell gateway (an ASA, a FortiGate, a Check Point)
// makes its key and a request; one of our CAs signs it (D323). The key
// never comes here; the certificate is recorded under the CA, kept to be
// shown again, and can be revoked.
func TestSignRequestForAPeer(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateRootCA("site", caOpts("Site CA"), true); err != nil {
		t.Fatal(err)
	}
	key, _ := pki.GenerateKey(pki.RSA2048)
	csr, err := pki.CreateCSR(key, pki.Subject{CN: "asa.example.net", O: "Branch"}, []string{"asa.example.net", "198.51.100.7"})
	if err != nil {
		t.Fatal(err)
	}
	o := pki.IssueOptions{Validity: 730 * 24 * time.Hour}
	cert, err := s.SignRequest("site", "asa-hq", csr, o)
	if err != nil {
		t.Fatal(err)
	}
	sn, _ := s.Load()
	ca := sn.CA("site")
	if err := cert.CheckSignatureFrom(ca.Cert); err != nil {
		t.Errorf("not signed by the CA: %v", err)
	}
	if cert.Subject.CommonName != "asa.example.net" || !reflect.DeepEqual(cert.DNSNames, []string{"asa.example.net"}) || len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != "198.51.100.7" {
		t.Errorf("names: %v %v %v", cert.Subject, cert.DNSNames, cert.IPAddresses)
	}
	if !key.Public().(*rsa.PublicKey).Equal(cert.PublicKey) {
		t.Error("the certificate is not for the request's key")
	}
	if got := cert.NotAfter.Sub(now); got < 729*24*time.Hour || got > 731*24*time.Hour {
		t.Errorf("valid for %v", got)
	}
	// Recorded under the CA, not as a certificate of this gateway.
	if sn.Cert("asa-hq") != nil {
		t.Error("a peer's signed certificate was stored as one of this gateway's")
	}
	serial := fmt.Sprintf("%X", cert.SerialNumber)
	var rec *Issued
	for i := range ca.Index.Issued {
		if ca.Index.Issued[i].Serial == serial {
			rec = &ca.Index.Issued[i]
		}
	}
	if rec == nil || rec.Name != "asa-hq" || !rec.Signed {
		t.Fatalf("index: %+v", ca.Index.Issued)
	}
	// Kept, to be shown again.
	again, err := s.IssuedPEM("site", serial)
	if err != nil || !strings.Contains(string(again), "BEGIN CERTIFICATE") {
		t.Fatalf("shown again: %v", err)
	}
	if b, _ := pem.Decode(again); b == nil || !reflect.DeepEqual(b.Bytes, cert.Raw) {
		t.Error("shown again: not the same certificate")
	}
	if _, err := s.IssuedPEM("site", "../../x"); err == nil {
		t.Error("a serial that is a path was read")
	}
	// One name per certificate of a CA.
	if _, err := s.SignRequest("site", "ASA-HQ", csr, o); err == nil {
		t.Error("a second certificate of the same name was signed")
	}
	// The names can be replaced: a request often carries a common name
	// alone, and the peer's IKE identity must be in the certificate.
	key2, _ := pki.GenerateKey(pki.ECDSAP256)
	csr2, _ := pki.CreateCSR(key2, pki.Subject{CN: "FGT60F"}, nil)
	o.SANs = []string{"fgt.example.net", "203.0.113.9"}
	c2, err := s.SignRequest("site", "fgt-branch", csr2, o)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c2.DNSNames, []string{"fgt.example.net"}) || len(c2.IPAddresses) != 1 {
		t.Errorf("replaced names: %v %v", c2.DNSNames, c2.IPAddresses)
	}
	// Revoked: on the CA's revocation list.
	if _, err := s.Revoke("site", serial, 1); err != nil {
		t.Fatal(err)
	}
	sn, _ = s.Load()
	if crl := sn.Anchor("site").CRL; crl == nil || len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(cert.SerialNumber) != 0 {
		t.Errorf("CRL: %+v", crl)
	}
}

// What is refused: not a request, a weak key, a request that names nothing,
// a CA that is not ours.
func TestSignRequestRefuses(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateRootCA("site", caOpts("Site CA"), true); err != nil {
		t.Fatal(err)
	}
	o := pki.IssueOptions{Validity: 730 * 24 * time.Hour}
	if _, err := s.SignRequest("site", "junk", []byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"), o); err == nil {
		t.Error("junk was signed")
	}
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "old.example"}}, weak)
	if _, err := s.SignRequest("site", "old", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), o); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Errorf("a 1024-bit RSA key: %v", err)
	}
	key, _ := pki.GenerateKey(pki.ECDSAP256)
	empty, _ := pki.CreateCSR(key, pki.Subject{}, nil)
	if _, err := s.SignRequest("site", "nobody", empty, o); err == nil {
		t.Error("a request that names nothing was signed")
	}
	ok, _ := pki.CreateCSR(key, pki.Subject{CN: "a.example"}, nil)
	if _, err := s.SignRequest("nosuch", "a", ok, o); err == nil {
		t.Error("signed by a CA that is not there")
	}
	if _, err := s.SignRequest("site", "../a", ok, o); err == nil {
		t.Error("a name that is a path was taken")
	}
}
