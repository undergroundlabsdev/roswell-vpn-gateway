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
	if err := Install(b, cert2, ca, now.Add(-48*time.Hour)); err == nil || !strings.Contains(err.Error(), "Make sure that the clocks of the two gateways are correct") {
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

// F29 (D361): with a new ClusterCA nothing that a former member holds, the
// CA's key included, makes a certificate this gateway's clusters accept.
// The gateway stays who it is, and Ensure finds everything in order.
func TestANewClusterCA(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	was, err := Ensure(dir, Host{Name: "gw1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	read := func(f string) []byte {
		b, _ := os.ReadFile(filepath.Join(dir, Dir, f))
		return b
	}
	oldKey, oldCA := read(fileCAKey), read(fileCACert)
	if err := NewClusterCA(dir, now); err != nil {
		t.Fatal(err)
	}
	is, err := Ensure(dir, Host{Name: "gw1"}, now)
	if err != nil || len(is.Created) != 0 {
		t.Fatalf("%v, made %v", err, is)
	}
	if is.UUID != was.UUID || !is.Web.Equal(was.Web) {
		t.Error("the UUID or the web certificate changed")
	}
	if bytes.Equal(oldKey, read(fileCAKey)) || is.CA.Equal(was.CA) || was.Gateway.CheckSignatureFrom(is.CA) == nil || is.Gateway.CheckSignatureFrom(is.CA) != nil {
		t.Error("the CA of before is still trusted")
	}
	// Cut short after the new files were made, and some put in place: the
	// next start finishes it.
	next := filepath.Join(dir, dirNext)
	if err := os.Mkdir(next, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{fileCAKey, fileCACert, fileGWKey, fileGWCert} {
		if err := writeFile(next, f, read(f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeFile(filepath.Join(dir, Dir), fileCACert, oldCA); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(dir, Host{Name: "gw1"}, now); err == nil {
		t.Fatal("the test's half-done change is not one")
	}
	if err := Recover(dir); err != nil {
		t.Fatal(err)
	}
	if again, err := Ensure(dir, Host{Name: "gw1"}, now); err != nil || !again.CA.Equal(is.CA) {
		t.Errorf("after a start: %v", err)
	}
	if _, err := os.Stat(next); err == nil {
		t.Error("the new files are still beside the identity")
	}
	if err := Recover(dir); err != nil {
		t.Errorf("with nothing to do: %v", err)
	}
}

// A ClusterCA that could not be put in place is forgotten when the gateway
// takes another's certificate, or becomes the gateway of a bundle (D365):
// the next start would have put it over that.
func TestALeftOverClusterCAIsForgotten(t *testing.T) {
	now := time.Now()
	a, b := t.TempDir(), t.TempDir()
	for _, d := range []string{a, b} {
		if _, err := Ensure(d, Host{Name: "gw"}, now); err != nil {
			t.Fatal(err)
		}
	}
	left := func() {
		next := filepath.Join(b, dirNext)
		if err := os.MkdirAll(next, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{fileCAKey, fileCACert, fileGWKey, fileGWCert} {
			data, _ := os.ReadFile(filepath.Join(b, Dir, f))
			if err := writeFile(next, f, data); err != nil {
				t.Fatal(err)
			}
		}
	}
	left()
	csr, err := NewRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	cert, ca, _, err := IssueFor(a, csr, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := Install(b, cert, ca, now); err != nil {
		t.Fatal(err)
	}
	same := func(what string) {
		if err := Recover(b); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		la, _ := Load(a)
		if lb, err := Load(b); err != nil || !lb.CA.Equal(la.CA) || lb.Gateway.CheckSignatureFrom(la.CA) != nil {
			t.Errorf("%s: the next start put the old CA back: %v", what, err)
		}
	}
	same("after a join")
	if err := NewClusterCA(b, now); err != nil {
		t.Fatal(err)
	}
	left()
	caCert, caKey, _ := ExportCA(a)
	la, _ := Load(a)
	if err := TakeOver(b, la.UUID, caCert, caKey, now); err != nil {
		t.Fatal(err)
	}
	same("after a bundle")
}
