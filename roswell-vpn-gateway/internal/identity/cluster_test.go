// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package identity

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestANewMemberTakesItsIdentityFromTheEstablishedGateway(t *testing.T) {
	now := time.Now()
	a, b := t.TempDir(), t.TempDir()
	ida, err := Ensure(a, Host{Name: "gw1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	idb, err := Ensure(b, Host{Name: "gw2"}, now)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, _ := os.ReadFile(filepath.Join(b, Dir, fileGWKey))

	csr, err := NewRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	// Until the certificate is installed nothing of gateway B has changed.
	if lb, err := Load(b); err != nil || lb.Gateway.SerialNumber.Cmp(idb.Gateway.SerialNumber) != 0 || !lb.HasCAKey {
		t.Fatalf("%v %+v", err, lb)
	}
	cert, ca, uuid, err := IssueFor(a, csr, now)
	if err != nil || uuid != idb.UUID {
		t.Fatalf("%v, for %s", err, uuid)
	}
	if err := Install(b, cert, ca, now); err != nil {
		t.Fatal(err)
	}
	lb, err := Load(b)
	if err != nil {
		t.Fatal(err)
	}
	// B now holds A's CA, a certificate from it with its own UUID and a
	// new key, and no CA key yet.
	if Fingerprint(lb.CA) != ida.CAFingerprint() || UUIDOf(lb.Gateway) != idb.UUID || lb.Gateway.CheckSignatureFrom(ida.CA) != nil || lb.HasCAKey {
		t.Errorf("after the install: %+v", lb)
	}
	if newKey, _ := os.ReadFile(filepath.Join(b, Dir, fileGWKey)); bytes.Equal(newKey, oldKey) {
		t.Error("the gateway kept its old key")
	}
	if !strings.HasPrefix(lb.Gateway.Subject.CommonName, CertPrefix) || len(lb.Gateway.Subject.CommonName) != len(CertPrefix)+serialDigits {
		t.Errorf("name %q", lb.Gateway.Subject.CommonName)
	}
	if _, err := os.Stat(filepath.Join(b, Dir, fileNewKey)); err == nil {
		t.Error("the kept key was not cleared away")
	}
	// The CA key follows, and only the right one is taken.
	other := t.TempDir()
	if _, err := Ensure(other, Host{}, now); err != nil {
		t.Fatal(err)
	}
	otherKey, _ := CAKey(other)
	if err := InstallCAKey(b, otherKey); err == nil {
		t.Error("the key of another CA was installed")
	}
	key, err := CAKey(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallCAKey(b, key); err != nil {
		t.Fatal(err)
	}
	if lb, _ := Load(b); !lb.HasCAKey {
		t.Error("no CA key after it was installed")
	}
	// B can now issue as well: the two hold one CA.
	c := t.TempDir()
	if _, err := Ensure(c, Host{}, now); err != nil {
		t.Fatal(err)
	}
	csrC, _ := NewRequest(c)
	if _, _, _, err := IssueFor(b, csrC, now); err != nil {
		t.Errorf("the new member cannot issue: %v", err)
	}
}

func TestRequestsAndCertificatesThatAreRefused(t *testing.T) {
	now := time.Now()
	a, b := t.TempDir(), t.TempDir()
	if _, err := Ensure(a, Host{}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(b, Host{}, now); err != nil {
		t.Fatal(err)
	}
	// A gateway does not issue for its own UUID, nor for something that
	// is no request.
	own, _ := NewRequest(a)
	if _, _, _, err := IssueFor(a, own, now); err == nil {
		t.Error("issued for its own UUID")
	}
	if _, _, _, err := IssueFor(a, []byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"), now); err == nil {
		t.Error("issued for rubbish")
	}
	// A certificate that is not for the request that is out is not installed.
	csr1, _ := NewRequest(b)
	cert1, ca, _, err := IssueFor(a, csr1, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRequest(b); err != nil { // a second request replaces the kept key
		t.Fatal(err)
	}
	if err := Install(b, cert1, ca, now); err == nil || !strings.Contains(err.Error(), "not for the key") {
		t.Errorf("a certificate for an earlier request: %v", err)
	}
	// Nor one issued by a CA other than the one named.
	csr2, _ := NewRequest(b)
	cert2, _, _, _ := IssueFor(a, csr2, now)
	lb, _ := Load(b)
	if err := Install(b, cert2, pemOf(lb.CA.Raw), now); err == nil || !strings.Contains(err.Error(), "not issued by that CA") {
		t.Errorf("a certificate from another CA: %v", err)
	}
	// Nor one whose time has not come: the clocks of the two gateways differ.
	if err := Install(b, cert2, ca, now.Add(-48*time.Hour)); err == nil || !strings.Contains(err.Error(), "check the clocks") {
		t.Errorf("a certificate from the future: %v", err)
	}
	// After the refusals B is unchanged and can still be read.
	if after, err := Load(b); err != nil || after.Gateway.SerialNumber.Cmp(lb.Gateway.SerialNumber) != 0 || !after.HasCAKey {
		t.Errorf("a refused install changed the gateway: %v", err)
	}
}

func pemOf(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
