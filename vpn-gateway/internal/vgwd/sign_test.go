// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/platform"
)

// A peer's request signed by a CA of the gateway (D323): the certificate
// comes back as PEM, is listed under the CA, can be shown again by its
// serial and revoked.
func TestSignShowRevoke(t *testing.T) {
	dir := t.TempDir()
	d := &daemon{lx: &platform.Linux{StateDir: dir}, pki: pkiStore(dir)}
	ask := func(req control.Request) control.Response {
		t.Helper()
		req.Op = control.OpPKI
		r := d.handlePKI(req)
		if !r.OK {
			t.Fatalf("%s: %s", req.Sub, r.Error)
		}
		return r
	}
	ask(control.Request{Sub: control.PKICACreate, Name: "site-ca"})
	key, _ := pki.GenerateKey(pki.ECDSAP256)
	csr, _ := pki.CreateCSR(key, pki.Subject{CN: "FGT60F"}, nil)
	r := ask(control.Request{Sub: control.PKISign, CA: "site-ca", Name: "fgt-branch", PEM: string(csr), SANs: []string{"fgt.example.net"}})
	b, _ := pem.Decode([]byte(r.Text))
	if b == nil {
		t.Fatalf("no certificate: %q", r.Text)
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "fgt.example.net" || cert.Subject.CommonName != "FGT60F" {
		t.Errorf("names: %v %v", cert.Subject, cert.DNSNames)
	}
	if v := time.Until(cert.NotAfter); v < certValidity-48*time.Hour || v > certValidity+time.Hour {
		t.Errorf("valid for %v", v)
	}
	list := func() control.PKIItem {
		for _, it := range ask(control.Request{Sub: control.PKIList}).PKI {
			if it.Kind == control.PKIKindCA && it.Name == "site-ca" {
				return it
			}
		}
		t.Fatal("the CA is not listed")
		return control.PKIItem{}
	}
	it := list()
	if it.Issued != 1 || len(it.Certs) != 1 || it.Certs[0].Name != "fgt-branch" || !it.Certs[0].Signed || it.Certs[0].Revoked {
		t.Fatalf("listed: %+v", it)
	}
	serial := it.Certs[0].Serial
	if again := ask(control.Request{Sub: control.PKIShow, CA: "site-ca", Name: serial}); again.Text != r.Text {
		t.Error("shown again: not the same certificate")
	}
	ask(control.Request{Sub: control.PKIRevoke, CA: "site-ca", Name: serial})
	if it := list(); !it.Certs[0].Revoked {
		t.Errorf("not revoked: %+v", it.Certs[0])
	}
	// A request with no CA named is refused.
	if r := d.handlePKI(control.Request{Op: control.OpPKI, Sub: control.PKISign, Name: "x", PEM: string(csr)}); r.OK {
		t.Error("signed with no CA")
	}
}
