// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package identity

import (
	"crypto/ecdsa"
	"crypto/x509"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var (
	now  = time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	host = Host{Name: "gw1", Addrs: []netip.Addr{netip.MustParseAddr("10.30.103.11"),
		netip.MustParseAddr("fd00:7ac0:face:3103::11"), netip.MustParseAddr("fe80::1")}}
)

func TestFirstRunCreatesEverything(t *testing.T) {
	dir := t.TempDir()
	id, err := Ensure(dir, host, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(id.Created) != 4 {
		t.Fatalf("created %v, want four things", id.Created)
	}
	if !validUUID(id.UUID) || id.UUID[14] != '4' {
		t.Fatalf("UUID %q is not a random UUID", id.UUID)
	}

	// ClusterCA: P-384, 20 years, a CA that signs nothing below itself.
	if id.CA.Subject.CommonName != "ClusterCA" || !id.CA.IsCA {
		t.Fatalf("CA subject %v, CA=%v", id.CA.Subject, id.CA.IsCA)
	}
	if k := id.CA.PublicKey.(*ecdsa.PublicKey); k.Curve.Params().BitSize != 384 {
		t.Fatalf("CA key is %d bits", k.Curve.Params().BitSize)
	}
	if id.CA.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("CA signed with %v", id.CA.SignatureAlgorithm)
	}
	if y := id.CA.NotAfter.Sub(now).Hours() / 24 / 365; y < 19.9 || y > 20.1 {
		t.Fatalf("CA lifetime %.2f years", y)
	}

	// Gateway certificate: default-<10 digits>, P-256, 2 years, carries the UUID.
	if !regexp.MustCompile(`^default-[1-9][0-9]{9}$`).MatchString(id.GatewayName) {
		t.Fatalf("gateway certificate name %q", id.GatewayName)
	}
	if id.GatewayName != "default-"+id.Gateway.SerialNumber.String() {
		t.Fatalf("name %q does not match serial %v", id.GatewayName, id.Gateway.SerialNumber)
	}
	if k := id.Gateway.PublicKey.(*ecdsa.PublicKey); k.Curve.Params().BitSize != 256 {
		t.Fatalf("gateway key is %d bits", k.Curve.Params().BitSize)
	}
	if y := id.Gateway.NotAfter.Sub(now).Hours() / 24 / 365; y < 1.9 || y > 2.1 {
		t.Fatalf("gateway certificate lifetime %.2f years", y)
	}
	if len(id.Gateway.URIs) != 1 || id.Gateway.URIs[0].String() != "urn:uuid:"+id.UUID {
		t.Fatalf("gateway certificate URIs %v, want the UUID", id.Gateway.URIs)
	}
	pool := x509.NewCertPool()
	pool.AddCert(id.CA)
	for _, use := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err := id.Gateway.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{use}}); err != nil {
			t.Fatalf("gateway certificate does not verify against ClusterCA: %v", err)
		}
	}

	// Web certificate: self-signed, not from ClusterCA, names and addresses.
	if err := id.Web.CheckSignatureFrom(id.CA); err == nil {
		t.Fatal("the web certificate was issued by ClusterCA")
	}
	if err := id.Web.VerifyHostname("gw1"); err != nil {
		t.Fatal(err)
	}
	if err := id.Web.VerifyHostname("10.30.103.11"); err != nil {
		t.Fatal(err)
	}
	if err := id.Web.VerifyHostname("fd00:7ac0:face:3103::11"); err != nil {
		t.Fatal(err)
	}
	if len(id.Web.IPAddresses) != 2 {
		t.Fatalf("web certificate addresses %v: the link-local one must be left out", id.Web.IPAddresses)
	}
	if fp := id.WebFingerprint(); len(fp) != 95 || strings.Count(fp, ":") != 31 {
		t.Fatalf("fingerprint %q", fp)
	}

	// Root only.
	entries, _ := os.ReadDir(filepath.Join(dir, Dir))
	if len(entries) != 7 {
		t.Fatalf("%d files, want 7", len(entries))
	}
	for _, e := range entries {
		fi, _ := e.Info()
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", e.Name(), fi.Mode().Perm())
		}
	}
	if di, _ := os.Stat(filepath.Join(dir, Dir)); di.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", di.Mode().Perm())
	}
}

func TestSecondRunKeepsEverything(t *testing.T) {
	dir := t.TempDir()
	a, err := Ensure(dir, host, now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Ensure(dir, Host{Name: "renamed"}, now.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Created) != 0 {
		t.Fatalf("second run created %v", b.Created)
	}
	if a.UUID != b.UUID || !a.CA.Equal(b.CA) || !a.Gateway.Equal(b.Gateway) || !a.Web.Equal(b.Web) {
		t.Fatal("second run replaced something")
	}
}

func TestTwoGatewaysDiffer(t *testing.T) {
	a, _ := Ensure(t.TempDir(), host, now)
	b, _ := Ensure(t.TempDir(), host, now)
	if a.UUID == b.UUID || a.CAFingerprint() == b.CAFingerprint() || a.GatewayName == b.GatewayName {
		t.Fatal("two gateways share an identity")
	}
	if err := b.Gateway.CheckSignatureFrom(a.CA); err == nil {
		t.Fatal("one gateway's certificate verifies against the other's ClusterCA")
	}
}

func TestRefusesMismatches(t *testing.T) {
	// A certificate that belongs to another gateway (copied state).
	a, b := t.TempDir(), t.TempDir()
	if _, err := Ensure(a, host, now); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(b, host, now); err != nil {
		t.Fatal(err)
	}
	other, _ := os.ReadFile(filepath.Join(b, Dir, fileUUID))
	if err := os.WriteFile(filepath.Join(a, Dir, fileUUID), other, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(a, host, now); err == nil || !strings.Contains(err.Error(), "belongs to gateway") {
		t.Fatalf("err = %v", err)
	}

	// A key that does not belong to its certificate.
	c := t.TempDir()
	if _, err := Ensure(c, host, now); err != nil {
		t.Fatal(err)
	}
	wrong, _ := os.ReadFile(filepath.Join(b, Dir, fileGWKey))
	if err := os.WriteFile(filepath.Join(c, Dir, fileGWKey), wrong, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(c, host, now); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("err = %v", err)
	}

	// A certificate whose key file is gone is not silently replaced.
	d := t.TempDir()
	if _, err := Ensure(d, host, now); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(d, Dir, fileCAKey))
	if _, err := Ensure(d, host, now); err == nil || !strings.Contains(err.Error(), "without its key") {
		t.Fatalf("err = %v", err)
	}
}

func TestSerialHasTenDigits(t *testing.T) {
	for i := 0; i < 200; i++ {
		n, err := decimalSerial()
		if err != nil {
			t.Fatal(err)
		}
		if len(n.String()) != 10 {
			t.Fatalf("serial %v has %d digits", n, len(n.String()))
		}
	}
}
