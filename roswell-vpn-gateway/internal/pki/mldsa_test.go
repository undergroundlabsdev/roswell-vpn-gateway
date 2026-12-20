// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package pki

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

// An ML-DSA-87 CA (D345): it issues ML-DSA-87 certificates by itself, signs
// an ML-DSA request, and signs a CRL; all of it verifies, and is described
// as ML-DSA-87.
func TestMLDSA87CA(t *testing.T) {
	ca, caKey, err := NewRootCA(CAOptions{Subject: Subject{CN: "PQ Root"}, KeyType: MLDSA87, Validity: 10 * 365 * 24 * time.Hour, PathLen: 0}, now)
	if err != nil {
		t.Fatal(err)
	}
	if ca.SignatureAlgorithm != x509.MLDSA87 || Describe(ca).KeyType != "ML-DSA-87" || !IsMLDSA(ca) {
		t.Errorf("CA: %v, %q", ca.SignatureAlgorithm, Describe(ca).KeyType)
	}
	// No key type asked for: the CA's own.
	leaf, leafKey, err := Issue(ca, caKey, IssueOptions{Subject: Subject{CN: "gw1"}, SANs: []string{"198.18.6.11"}, Validity: 2 * 365 * 24 * time.Hour}, big.NewInt(2), now)
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := leafKey.(*mldsa.PrivateKey); !ok || k.PublicKey().Parameters() != mldsa.MLDSA87() {
		t.Errorf("leaf key %T", leafKey)
	}
	if leaf.SignatureAlgorithm != x509.MLDSA87 || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("leaf: %v, usage %v", leaf.SignatureAlgorithm, leaf.KeyUsage)
	}
	if err := Verify(leaf, nil, []*x509.Certificate{ca}, now); err != nil {
		t.Errorf("does not verify: %v", err)
	}
	// A peer's ML-DSA-65 request: ML-DSA, so signed.
	peerKey, _ := GenerateKey(MLDSA65)
	csrPEM, err := CreateCSR(peerKey, Subject{CN: "peer"}, []string{"peer.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignCSR(ca, caKey, csr, IssueOptions{Validity: time.Hour}, big.NewInt(3), now)
	if err != nil || signed.CheckSignatureFrom(ca) != nil || Describe(signed).KeyType != "ML-DSA-65" {
		t.Errorf("signed request: %v", err)
	}
	// The revocation list.
	crlPEM, err := CRL(ca, caKey, []Revoked{{Serial: big.NewInt(3), At: now}}, 7, now, now.Add(90*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	crl, err := ParseCRL(crlPEM)
	if err != nil || crl.CheckSignatureFrom(ca) != nil || crl.SignatureAlgorithm != x509.MLDSA87 || crl.Number.Int64() != 7 || len(crl.RevokedCertificateEntries) != 1 {
		t.Errorf("CRL: %v", err)
	}
	// The key is kept as its seed, the form strongSwan reads (D345).
	k, _ := KeyPEM(leafKey)
	b, _ := pem.Decode(k)
	if len(b.Bytes) != 54 || !strings.Contains(string(b.Bytes), "\x80\x20") {
		t.Errorf("PKCS#8 of %d bytes", len(b.Bytes))
	}
	if back, err := ParseKey(k); err != nil || !KeyMatches(leaf, back) {
		t.Errorf("round trip: %v", err)
	}
	if IssuedKeyType(ca.PublicKey) != MLDSA87 {
		t.Errorf("issued key type %v", IssuedKeyType(ca.PublicKey))
	}
}

// A CA of the gateway signs only keys of its own kind (D345): a chain with
// an ECDSA signature in it is not post-quantum, and one with ML-DSA under
// ECDSA is not either.
func TestCAsSignOnlyTheirKind(t *testing.T) {
	pq, pqKey, err := NewRootCA(CAOptions{Subject: Subject{CN: "PQ"}, KeyType: MLDSA87, Validity: time.Hour * 24, PathLen: 1}, now)
	if err != nil {
		t.Fatal(err)
	}
	ec, ecKey, err := NewRootCA(CAOptions{Subject: Subject{CN: "EC"}, KeyType: ECDSAP384, Validity: time.Hour * 24, PathLen: 1}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Issue(pq, pqKey, IssueOptions{Subject: Subject{CN: "x"}, KeyType: ECDSAP256, Validity: time.Hour}, big.NewInt(2), now); err == nil || !strings.Contains(err.Error(), "post-quantum") {
		t.Errorf("an ML-DSA CA issued an ECDSA key: %v", err)
	}
	if _, _, err := Issue(ec, ecKey, IssueOptions{Subject: Subject{CN: "x"}, KeyType: MLDSA87, Validity: time.Hour}, big.NewInt(2), now); err == nil || !strings.Contains(err.Error(), "ML-DSA") {
		t.Errorf("an ECDSA CA issued an ML-DSA key: %v", err)
	}
	if _, _, err := NewIntermediateCA(pq, pqKey, CAOptions{Subject: Subject{CN: "mid"}, KeyType: ECDSAP384, Validity: time.Hour, PathLen: 0}, big.NewInt(3), now); err == nil {
		t.Error("an ML-DSA CA signed an ECDSA CA")
	}
	for _, c := range []struct {
		ca   *x509.Certificate
		key  KeyType
		sign func(*x509.CertificateRequest) error
	}{
		{pq, ECDSAP256, func(r *x509.CertificateRequest) error {
			_, err := SignCSR(pq, pqKey, r, IssueOptions{Validity: time.Hour}, big.NewInt(4), now)
			return err
		}},
		{ec, MLDSA87, func(r *x509.CertificateRequest) error {
			_, err := SignCSR(ec, ecKey, r, IssueOptions{Validity: time.Hour}, big.NewInt(4), now)
			return err
		}},
	} {
		k, _ := GenerateKey(c.key)
		p, _ := CreateCSR(k, Subject{CN: "peer"}, nil)
		r, err := ParseCSR(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.sign(r); err == nil {
			t.Errorf("%s CA signed a %s request", Describe(c.ca).KeyType, c.key.Label())
		}
	}
	// What a classical CA issued before is unchanged: ECDSA P-256.
	leaf, _, err := Issue(ec, ecKey, IssueOptions{Subject: Subject{CN: "y"}, Validity: time.Hour}, big.NewInt(5), now)
	if err != nil || Describe(leaf).KeyType != "ECDSA P-256" || IsMLDSA(leaf) {
		t.Errorf("default from an ECDSA CA: %v", err)
	}
}

// Keys OpenSSL 3.5 made (testdata, made for this test and used nowhere
// else): its default form holds the seed and the expanded key, and is read
// by its seed; the expanded key alone, which has no seed, is refused with
// a word on how to save it with one.
func TestMLDSAKeyFromOpenSSL(t *testing.T) {
	both, err := os.ReadFile("testdata/openssl-mldsa87-both.pem")
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, _ := os.ReadFile("testdata/openssl-mldsa87.pub")
	b, _ := pem.Decode(pubPEM)
	pub, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseKey(both)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.(*mldsa.PublicKey).Equal(key.Public()) {
		t.Error("not the key OpenSSL made")
	}
	expanded, _ := os.ReadFile("testdata/openssl-mldsa87-expanded.pem")
	if _, err := ParseKey(expanded); err == nil || !strings.Contains(err.Error(), "seed") {
		t.Errorf("expanded alone: %v", err)
	}
	// A seed with another key's expanded form.
	other, _ := GenerateKey(MLDSA87)
	seed := other.(*mldsa.PrivateKey).Bytes()
	bb, _ := pem.Decode(both)
	var p pkcs8Key
	if _, err := asn1.Unmarshal(bb.Bytes, &p); err != nil {
		t.Fatal(err)
	}
	var parts mldsaBoth
	if _, err := asn1.Unmarshal(p.PrivateKey, &parts); err != nil {
		t.Fatal(err)
	}
	parts.Seed = seed
	p.PrivateKey, _ = asn1.Marshal(parts)
	der, _ := asn1.Marshal(p)
	if _, err := ParseKey(der); err == nil {
		t.Error("a seed and an expanded key of two keys accepted")
	}
	// Not an ML-DSA key: the parser of its own says nothing.
	ec, _ := GenerateKey(ECDSAP256)
	der, _ = x509.MarshalPKCS8PrivateKey(ec)
	if _, isML, _ := parseMLDSAKey(der); isML {
		t.Error("an ECDSA key taken for ML-DSA")
	}
	var bad pkcs8Key
	bad.Algo = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}}
	bad.PrivateKey = []byte{0x04, 0x01, 0x00}
	der, _ = asn1.Marshal(bad)
	if _, isML, err := parseMLDSAKey(der); !isML || err == nil {
		t.Errorf("a broken ML-DSA key: %v %v", isML, err)
	}
}

func TestOfferedKeyTypes(t *testing.T) {
	for _, k := range Offered {
		if !IsOffered(k) || k.Label() == string(k) {
			t.Errorf("%s", k)
		}
	}
	// ML-DSA-65 and -87 are offered; ML-DSA-44 is not made (D346, the
	// user, 2026-12-08), only read where it comes from elsewhere.
	for _, k := range []KeyType{MLDSA65, MLDSA87} {
		if !IsOffered(k) {
			t.Errorf("%q not offered", k)
		}
	}
	for _, k := range []KeyType{MLDSA44, RSA2048, Ed25519, "", "mldsa"} {
		if IsOffered(k) {
			t.Errorf("%q offered", k)
		}
	}
	if _, err := GenerateKey(MLDSA44); err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
		t.Errorf("an ML-DSA-44 key: %v", err)
	}
}

// foreignCA is an ML-DSA CA made elsewhere, as another organisation's
// would be imported: the gateway makes no ML-DSA-44 key itself (D346).
func foreignCA(t *testing.T, p mldsa.Parameters) (*x509.Certificate, *mldsa.PrivateKey) {
	t.Helper()
	key, err := mldsa.GenerateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := caTemplate(CAOptions{Subject: Subject{CN: "Foreign " + p.String()}, Validity: 24 * time.Hour}, big.NewInt(1), now)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key
}

// A certificate from an ML-DSA CA is of the CA's own level unless asked
// for another; one from an ML-DSA-44 CA (imported) is ML-DSA-65, since -44
// is not made (D346, the user, 2026-12-08). An ML-DSA CA signs a peer's
// request of any level, ML-DSA-44 included. The lists say the level and
// that it is post-quantum.
func TestMLDSALevelsInAChain(t *testing.T) {
	type ca struct {
		kt   KeyType
		cert *x509.Certificate
		key  crypto.Signer
		want KeyType
	}
	var cas []ca
	for _, kt := range []KeyType{MLDSA65, MLDSA87} {
		c, k, err := NewRootCA(CAOptions{Subject: Subject{CN: "PQ " + string(kt)}, KeyType: kt, Validity: 24 * time.Hour}, now)
		if err != nil {
			t.Fatal(err)
		}
		cas = append(cas, ca{kt, c, k, kt})
	}
	c44, k44 := foreignCA(t, mldsa.MLDSA44())
	cas = append(cas, ca{MLDSA44, c44, k44, MLDSA65})
	if _, _, err := NewRootCA(CAOptions{Subject: Subject{CN: "PQ 44"}, KeyType: MLDSA44, Validity: time.Hour}, now); err == nil {
		t.Error("an ML-DSA-44 CA was made")
	}
	for _, c := range cas {
		if got := Describe(c.cert).KeyType; got != c.kt.Label() {
			t.Errorf("CA %s: %q", c.kt, got)
		}
		if got := IssuedKeyType(c.cert.PublicKey); got != c.want {
			t.Errorf("CA %s issues %v by itself, want %v", c.kt, got, c.want)
		}
		for i, kt := range []KeyType{"", MLDSA65, MLDSA87, MLDSA44, ECDSAP256} {
			leaf, _, err := Issue(c.cert, c.key, IssueOptions{Subject: Subject{CN: "x"}, KeyType: kt, Validity: time.Hour}, big.NewInt(int64(i+2)), now)
			if kt == ECDSAP256 || kt == MLDSA44 {
				if err == nil {
					t.Errorf("CA %s issued %s", c.kt, kt)
				}
				continue
			}
			want := kt
			if want == "" {
				want = c.want
			}
			if err != nil || leaf.CheckSignatureFrom(c.cert) != nil || Describe(leaf).KeyType != want.Label() {
				t.Errorf("CA %s, key %q: %v", c.kt, kt, err)
			}
		}
		// A peer's ML-DSA-44 request is signed: a peer may use it.
		pk, _ := mldsa.GenerateKey(mldsa.MLDSA44())
		p, _ := CreateCSR(pk, Subject{CN: "peer"}, nil)
		r, err := ParseCSR(p)
		if err != nil {
			t.Fatal(err)
		}
		if s, err := SignCSR(c.cert, c.key, r, IssueOptions{Validity: time.Hour}, big.NewInt(9), now); err != nil || Describe(s).KeyType != "ML-DSA-44" {
			t.Errorf("CA %s, a peer's ML-DSA-44 request: %v", c.kt, err)
		}
	}
	for pub, want := range map[crypto.PublicKey]int{c44.PublicKey: 44, cas[0].cert.PublicKey: 65, cas[1].cert.PublicKey: 87} {
		if got := MLDSALevel(pub); got != want {
			t.Errorf("level %d, want %d", got, want)
		}
	}
	ec, _ := GenerateKey(ECDSAP256)
	ec384, _ := GenerateKey(ECDSAP384)
	if MLDSALevel(ec.Public()) != 0 || !IsP256(ec.Public()) || IsP256(ec384.Public()) || IsP256(c44.PublicKey) {
		t.Error("IsP256 or MLDSALevel of an ECDSA key")
	}
	for in, want := range map[string]string{"ML-DSA-65": "ML-DSA-65 (post-quantum)", "ML-DSA-44": "ML-DSA-44 (post-quantum)",
		"ML-DSA-87": "ML-DSA-87 (post-quantum)", "ECDSA P-384": "ECDSA P-384", "RSA 2048": "RSA 2048"} {
		if got := KeyText(in); got != want {
			t.Errorf("KeyText(%q) = %q", in, got)
		}
	}
}
