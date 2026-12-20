// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package pki

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)

func TestAllKeyTypesBuildAVerifiableChain(t *testing.T) {
	for _, kt := range KeyTypes {
		t.Run(string(kt), func(t *testing.T) {
			if kt == MLDSA44 {
				// Read, never made (D346): TestMLDSALevelsInAChain
				// builds an ML-DSA-44 CA as another organisation would.
				if _, err := GenerateKey(kt); err == nil {
					t.Error("an ML-DSA-44 key was made")
				}
				return
			}
			ca, caKey, err := NewRootCA(CAOptions{Subject: Subject{CN: "Lab Root", O: "Lab"}, KeyType: kt, Validity: 10 * 365 * 24 * time.Hour, PathLen: 1}, now)
			if err != nil {
				t.Fatal(err)
			}
			mid, midKey, err := NewIntermediateCA(ca, caKey, CAOptions{Subject: Subject{CN: "Lab Issuing"}, KeyType: kt, Validity: 5 * 365 * 24 * time.Hour, PathLen: 0}, big.NewInt(2), now)
			if err != nil {
				t.Fatal(err)
			}
			leaf, leafKey, err := Issue(mid, midKey, IssueOptions{Subject: Subject{CN: "gw1.lab.example"},
				SANs: []string{"172.30.101.101", "gw1.lab.example", "vpn@lab.example"}, KeyType: kt,
				Validity: 2 * 365 * 24 * time.Hour, Usage: Usage{ServerAuth: true, ClientAuth: true, IKEIntermediate: true}}, big.NewInt(3), now)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(leaf, []*x509.Certificate{mid}, []*x509.Certificate{ca}, now); err != nil {
				t.Errorf("chain does not verify: %v", err)
			}
			if !KeyMatches(leaf, leafKey) || KeyMatches(leaf, midKey) {
				t.Errorf("KeyMatches wrong")
			}
			info := Describe(leaf)
			if info.IsCA || len(info.SANs) != 3 || !strings.Contains(info.Fingerprint, ":") || info.KeyType == "unknown" {
				t.Errorf("info = %+v", info)
			}
			if d := Describe(mid); !d.IsCA || d.PathLen != "0" {
				t.Errorf("intermediate pathlen %q", d.PathLen)
			}
			if !Describe(ca).SelfSigned {
				t.Errorf("root not self-signed")
			}
			for _, id := range []string{"172.30.101.101", "gw1.lab.example", "vpn@lab.example", "CN=gw1.lab.example"} {
				if !HasIdentity(leaf, id) {
					t.Errorf("identity %s not found", id)
				}
			}
			if HasIdentity(leaf, "172.30.101.102") {
				t.Errorf("wrong IP accepted as identity")
			}
			// Keys round-trip through PEM.
			pemKey, _ := KeyPEM(leafKey)
			back, err := ParseKey(pemKey)
			if err != nil || !KeyMatches(leaf, back) {
				t.Errorf("key PEM round trip: %v", err)
			}
		})
	}
}

func TestLeafNeverOutlivesIssuerAndExpiredCARefuses(t *testing.T) {
	ca, key, _ := NewRootCA(CAOptions{Subject: Subject{CN: "short"}, Validity: 24 * time.Hour, PathLen: -1}, now)
	leaf, _, err := Issue(ca, key, IssueOptions{Subject: Subject{CN: "x"}, Validity: 365 * 24 * time.Hour}, big.NewInt(2), now)
	if err != nil || leaf.NotAfter.After(ca.NotAfter) {
		t.Errorf("leaf outlives CA: %v", err)
	}
	if _, _, err := Issue(ca, key, IssueOptions{Subject: Subject{CN: "y"}, Validity: time.Hour}, big.NewInt(3), now.Add(48*time.Hour)); err == nil {
		t.Errorf("an expired CA must not issue")
	}
	if _, _, err := Issue(leaf, key, IssueOptions{Subject: Subject{CN: "z"}}, big.NewInt(4), now); err == nil {
		t.Errorf("a non-CA must not issue")
	}
}

func TestCSRFlow(t *testing.T) {
	ca, caKey, _ := NewRootCA(CAOptions{Subject: Subject{CN: "CA"}, Validity: time.Hour * 24 * 365, PathLen: -1}, now)
	key, _ := GenerateKey(ECDSAP384)
	csrPEM, err := CreateCSR(key, Subject{CN: "site2", O: "Lab"}, []string{"172.30.102.102", "site2.lab.example"})
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := SignCSR(ca, caKey, csr, IssueOptions{Validity: 24 * time.Hour}, big.NewInt(9), now)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "site2" || len(cert.IPAddresses) != 1 || !KeyMatches(cert, key) {
		t.Errorf("signed CSR = %+v", Describe(cert))
	}
}

func TestCRL(t *testing.T) {
	ca, caKey, _ := NewRootCA(CAOptions{Subject: Subject{CN: "CA"}, Validity: time.Hour * 24 * 365, PathLen: -1}, now)
	data, err := CRL(ca, caKey, []Revoked{{Serial: big.NewInt(7), At: now, Reason: 1}}, 1, now, now.Add(7*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	crl, err := ParseCRL(data)
	if err != nil || len(crl.RevokedCertificateEntries) != 1 || crl.CheckSignatureFrom(ca) != nil {
		t.Errorf("CRL: %v", err)
	}
}

func TestParseCertsFormats(t *testing.T) {
	ca, _, _ := NewRootCA(CAOptions{Subject: Subject{CN: "A"}, Validity: time.Hour, PathLen: -1}, now)
	cb, _, _ := NewRootCA(CAOptions{Subject: Subject{CN: "B"}, Validity: time.Hour, PathLen: -1}, now)
	two := CertPEM(ca, cb)
	if cs, err := ParseCerts(append([]byte("# a comment line\n"), two...)); err != nil || len(cs) != 2 {
		t.Errorf("PEM bundle: %d %v", len(cs), err)
	}
	if cs, err := ParseCerts(ca.Raw); err != nil || len(cs) != 1 {
		t.Errorf("DER: %v", err)
	}
	// Certificates-only PKCS#7, as CAs hand out (.p7b).
	sd, _ := asn1.Marshal(signedData{Version: 1,
		DigestAlgorithms: asn1.RawValue{Class: 0, Tag: 17, IsCompound: true},
		ContentInfo:      asn1.RawValue{FullBytes: mustMarshal(t, struct{ T asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}})},
		Certificates:     asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: append(append([]byte{}, ca.Raw...), cb.Raw...)},
		SignerInfos:      asn1.RawValue{Class: 0, Tag: 17, IsCompound: true},
	})
	p7, _ := asn1.Marshal(contentInfo{ContentType: oidSignedData, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: sd}})
	for _, data := range [][]byte{p7, pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: p7})} {
		if cs, err := ParseCerts(data); err != nil || len(cs) != 2 || cs[1].Subject.CommonName != "B" {
			t.Errorf("PKCS#7: %v", err)
		}
	}
	if _, err := ParseCerts([]byte("junk")); err == nil {
		t.Errorf("junk accepted")
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPKCS12RoundTrip(t *testing.T) {
	ca, caKey, _ := NewRootCA(CAOptions{Subject: Subject{CN: "CA"}, Validity: time.Hour * 24, PathLen: -1}, now)
	leaf, key, _ := Issue(ca, caKey, IssueOptions{Subject: Subject{CN: "gw"}, Validity: time.Hour}, big.NewInt(2), now)
	p12, err := EncodePKCS12(key, leaf, []*x509.Certificate{ca}, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	k, c, chain, err := ParsePKCS12(p12, "s3cret")
	if err != nil || !KeyMatches(c, k) || len(chain) != 1 {
		t.Fatalf("PKCS#12: %v", err)
	}
	if _, _, _, err := ParsePKCS12(p12, "wrong"); err == nil {
		t.Errorf("wrong passphrase accepted")
	}
}

func TestDistinguishedNames(t *testing.T) {
	ca, key, _ := NewRootCA(CAOptions{Subject: Subject{CN: "CA"}, Validity: time.Hour, PathLen: -1}, now)
	leaf, _, _ := Issue(ca, key, IssueOptions{Subject: Subject{C: "US", O: "Lab", OU: "VPN", CN: "gw1"}, Validity: time.Hour}, big.NewInt(2), now)
	// Certificate order, the way strongSwan prints and matches it.
	if got := DN(leaf.RawSubject); got != "C=US, O=Lab, OU=VPN, CN=gw1" {
		t.Errorf("DN = %q", got)
	}
	if Describe(leaf).Issuer != "CN=CA" {
		t.Errorf("issuer = %q", Describe(leaf).Issuer)
	}
	for id, want := range map[string]bool{
		"C=US, O=Lab, OU=VPN, CN=gw1": true,
		"c=us,o=lab,ou=vpn,cn=GW1":    true,
		"/C=US/O=Lab/OU=VPN/CN=gw1":   true,
		"CN=gw1, OU=VPN, O=Lab, C=US": false, // Go's reversed order: strongSwan would not match it
		"C=US, O=Lab, CN=gw1":         false,
	} {
		if HasIdentity(leaf, id) != want {
			t.Errorf("HasIdentity(%q) = %v", id, !want)
		}
	}
	if !SameDN(`O=A\, Inc, CN=x`, "O=a\\, inc,CN=X") {
		t.Errorf("escaped comma")
	}
}
