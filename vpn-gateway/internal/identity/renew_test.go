// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package identity

import (
	"crypto/ecdsa"
	"crypto/x509"
	"os"
	"path/filepath"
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
