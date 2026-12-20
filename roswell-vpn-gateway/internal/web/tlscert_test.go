// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/pki"
)

func pair(t *testing.T, kt pki.KeyType) *tls.Certificate {
	t.Helper()
	now := time.Now()
	ca, caKey, err := pki.NewRootCA(pki.CAOptions{Subject: pki.Subject{CN: "CA " + string(kt)}, KeyType: kt, Validity: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	if kt == pki.ECDSAP384 {
		kt = pki.ECDSAP256
	}
	leaf, key, err := pki.Issue(ca, caKey, pki.IssueOptions{Subject: pki.Subject{CN: "gw"}, SANs: []string{"127.0.0.1"}, KeyType: kt, Validity: time.Hour}, ca.SerialNumber, now)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, _ := pki.KeyPEM(key)
	c, err := tls.X509KeyPair(pki.CertPEM(leaf), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &c
}

// The web server shows its ML-DSA certificate only to a browser that
// offers ML-DSA in TLS 1.3, and the classical one to every other (D346).
func TestPickCertificate(t *testing.T) {
	classical, pq := pair(t, pki.ECDSAP384), pair(t, pki.MLDSA87)
	pick := PickCertificate(classical, pq)
	tls13 := []uint16{tls.VersionTLS13, tls.VersionTLS12}
	for _, c := range []struct {
		what     string
		versions []uint16
		schemes  []tls.SignatureScheme
		want     *tls.Certificate
	}{
		{"ML-DSA-87 offered", tls13, []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.MLDSA87}, pq},
		{"ML-DSA-65 alone offered", tls13, []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.MLDSA65}, classical},
		{"no ML-DSA", tls13, []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256}, classical},
		{"TLS 1.2 only", []uint16{tls.VersionTLS12}, []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.MLDSA87}, classical},
		{"nothing fits", tls13, []tls.SignatureScheme{tls.PSSWithSHA256}, classical},
	} {
		hello := &tls.ClientHelloInfo{SupportedVersions: c.versions, SignatureSchemes: c.schemes, SupportedCurves: []tls.CurveID{tls.CurveP256, tls.X25519},
			CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, SupportedPoints: []uint8{0}}
		got, err := pick(hello)
		if err != nil || got != c.want {
			t.Errorf("%s: the %s certificate", c.what, map[bool]string{true: "ML-DSA", false: "classical"}[got == pq])
		}
	}
	if got, _ := PickCertificate(classical, nil)(&tls.ClientHelloInfo{SupportedVersions: tls13, SignatureSchemes: []tls.SignatureScheme{tls.MLDSA87}}); got != classical {
		t.Error("no ML-DSA certificate, and not the classical one")
	}
	// A real handshake: Go's client offers ML-DSA in TLS 1.3, not in 1.2.
	for maxVer, wantPQ := range map[uint16]bool{tls.VersionTLS13: true, tls.VersionTLS12: false} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s := tls.Server(c, &tls.Config{GetCertificate: pick, MinVersion: tls.VersionTLS12})
			_ = s.Handshake()
			s.Close()
		}()
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MaxVersion: maxVer}) // #nosec: a test of which certificate comes
		ln.Close()
		if err != nil {
			t.Fatal(err)
		}
		leaf := conn.ConnectionState().PeerCertificates[0]
		conn.Close()
		if gotPQ := leaf.SignatureAlgorithm == x509.MLDSA87; gotPQ != wantPQ {
			t.Errorf("TLS %x: %v", maxVer, leaf.SignatureAlgorithm)
		}
	}
}
