// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package identity

import (
	"crypto/ecdsa"
	"crypto/x509"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Half way through their lives both certificates are renewed (D294), with
// the same key, subject, names and UUID, and a new serial and lifetime.
func TestRenewAtHalfLife(t *testing.T) {
	dir := t.TempDir()
	id, err := Ensure(dir, host, now)
	if err != nil {
		t.Fatal(err)
	}
	if renewed, notes, err := Renew(dir, now.Add(CertLifetime/2-24*time.Hour)); err != nil || len(renewed)+len(notes) != 0 {
		t.Fatalf("before half way: %v %v %v", renewed, notes, err)
	}
	later := now.Add(CertLifetime/2 + time.Hour)
	renewed, notes, err := Renew(dir, later)
	if err != nil || len(renewed) != 2 || len(notes) != 0 {
		t.Fatalf("%v %v %v", renewed, notes, err)
	}
	again, err := Ensure(dir, host, later)
	if err != nil {
		t.Fatalf("the renewed identity does not load: %v", err)
	}
	if again.UUID != id.UUID || uuidOf(again.Gateway) != id.UUID || again.GatewayName != id.GatewayName {
		t.Fatalf("the gateway is not the same: %s %s", again.UUID, again.GatewayName)
	}
	if again.Gateway.SerialNumber.Cmp(id.Gateway.SerialNumber) == 0 || !again.Gateway.NotAfter.After(id.Gateway.NotAfter) {
		t.Fatal("the gateway certificate was not renewed")
	}
	if !samePublicKey(again.Gateway, id.Gateway) || !samePublicKey(again.Web, id.Web) {
		t.Fatal("a renewal changed the key")
	}
	if err := again.Gateway.CheckSignatureFrom(id.CA); err != nil {
		t.Fatal(err)
	}
	if again.Web.NotAfter.Sub(later) < CertLifetime-time.Hour || len(again.Web.IPAddresses) != len(id.Web.IPAddresses) || again.Web.Subject.CommonName != id.Web.Subject.CommonName {
		t.Fatalf("web certificate: %v %v", again.Web.NotAfter, again.Web.IPAddresses)
	}
	// Renewed again only half way through the new life.
	if renewed, _, _ := Renew(dir, later.Add(time.Hour)); len(renewed) != 0 {
		t.Fatalf("renewed twice: %v", renewed)
	}
}

// A member without the cluster CA's key cannot renew the gateway
// certificate: it says so and keeps it; the web certificate is its own.
func TestRenewWithoutTheCAKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := Ensure(dir, host, now); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, Dir, fileCAKey)); err != nil {
		t.Fatal(err)
	}
	renewed, notes, err := Renew(dir, now.Add(CertLifetime/2+time.Hour))
	if err != nil || len(renewed) != 1 || renewed[0] != RenewedWeb || len(notes) != 1 {
		t.Fatalf("%v %v %v", renewed, notes, err)
	}
}

func samePublicKey(a, b *x509.Certificate) bool {
	pa, ok := a.PublicKey.(*ecdsa.PublicKey)
	return ok && pa.Equal(b.PublicKey)
}

// The web certificate names the gateway by its host name and its full
// name, the full name as its common name (D355).
func TestWebCertificateNamesTheFullName(t *testing.T) {
	dir := t.TempDir()
	h := host
	h.FQDN = "gw1.lab.test"
	id, err := Ensure(dir, h, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := id.Web.DNSNames; len(got) != 2 || got[0] != "gw1" || got[1] != "gw1.lab.test" {
		t.Fatalf("names %v", got)
	}
	if id.Web.Subject.CommonName != "gw1.lab.test" {
		t.Fatalf("common name %q", id.Web.Subject.CommonName)
	}
	for _, n := range []string{"gw1", "gw1.lab.test", "172.30.103.11"} {
		if err := id.Web.VerifyHostname(n); err != nil {
			t.Error(err)
		}
	}
	if WebNamesStale(id.Web, h) != "" {
		t.Fatalf("a new certificate is stale: %s", WebNamesStale(id.Web, h))
	}
}

// A web certificate that does not name the gateway as it is now is made
// again with the same key: a new address (DHCP), a domain given later;
// nothing changes while it does, or while the gateway has no address
// (D355).
func TestRefreshWebWhenTheNamesChange(t *testing.T) {
	dir := t.TempDir()
	id, err := Ensure(dir, host, now)
	if err != nil {
		t.Fatal(err)
	}
	if why, err := RefreshWeb(dir, host, now.Add(time.Hour)); err != nil || why != "" {
		t.Fatalf("refreshed a certificate that names the gateway: %q %v", why, err)
	}
	moved := host
	moved.Addrs = []netip.Addr{netip.MustParseAddr("172.30.10.225")}
	why, err := RefreshWeb(dir, moved, now.Add(2*time.Hour))
	if err != nil || !strings.Contains(why, "172.30.10.225") {
		t.Fatalf("not refreshed for a new address: %q %v", why, err)
	}
	web, err := WebCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !samePublicKey(web, id.Web) || web.SerialNumber.Cmp(id.Web.SerialNumber) == 0 {
		t.Fatal("the key changed, or the serial did not")
	}
	if len(web.IPAddresses) != 1 || web.IPAddresses[0].String() != "172.30.10.225" || web.VerifyHostname("172.30.103.11") == nil {
		t.Fatalf("addresses %v: the old one is still named", web.IPAddresses)
	}
	if err := web.CheckSignature(web.SignatureAlgorithm, web.RawTBSCertificate, web.Signature); err != nil {
		t.Fatalf("not self-signed: %v", err)
	}
	if web.NotAfter.Sub(now.Add(2*time.Hour)) < CertLifetime-time.Hour {
		t.Fatalf("lifetime ends %v", web.NotAfter)
	}
	// The same again: nothing. No address for a moment: nothing.
	if why, _ := RefreshWeb(dir, moved, now.Add(3*time.Hour)); why != "" {
		t.Fatalf("refreshed twice: %s", why)
	}
	gone := moved
	gone.Addrs = nil
	if why, _ := RefreshWeb(dir, gone, now.Add(3*time.Hour)); why != "" {
		t.Fatalf("refreshed without an address: %s", why)
	}
	// A domain given later: the full name is added.
	named := moved
	named.FQDN = "gw1.lab.test"
	if why, err := RefreshWeb(dir, named, now.Add(4*time.Hour)); err != nil || why == "" {
		t.Fatalf("not refreshed for the full name: %v", err)
	}
	web, _ = WebCert(dir)
	if web.VerifyHostname("gw1.lab.test") != nil || web.Subject.CommonName != "gw1.lab.test" {
		t.Fatalf("names %v, common name %q", web.DNSNames, web.Subject.CommonName)
	}
	// What Ensure finds afterwards is the new one, with its key.
	again, err := Ensure(dir, named, now.Add(5*time.Hour))
	if err != nil || again.Web.SerialNumber.Cmp(web.SerialNumber) != 0 {
		t.Fatalf("%v", err)
	}
}
