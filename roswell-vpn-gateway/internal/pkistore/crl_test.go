// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package pkistore

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

const day = 24 * time.Hour

// clockStore is a store whose time the test moves.
func clockStore(t *testing.T, at *time.Time) *Store {
	dir := t.TempDir()
	return &Store{SwanctlDir: filepath.Join(dir, "swanctl"), ToolDir: filepath.Join(dir, "tool"), Now: func() time.Time { return *at }}
}

func revokedSerials(t *testing.T, s *Store, ca string) []string {
	t.Helper()
	sn, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	c := sn.CA(ca)
	if c == nil || c.CRL == nil {
		t.Fatalf("CA %s has no CRL loaded", ca)
	}
	var out []string
	for _, e := range c.CRL.RevokedCertificateEntries {
		out = append(out, e.SerialNumber.Text(16))
	}
	sort.Strings(out)
	return out
}

// A CRL of the gateway's own CA is valid CRLValidity; it is due for a new
// signature only once less than CRLRenewBefore is left (D342). Signed
// again, it holds the same revoked serials, a higher CRL number and new
// dates, in both of its places.
func TestOwnCRLRenewedInItsWindow(t *testing.T) {
	at := now
	s := clockStore(t, &at)
	if _, err := s.CreateRootCA("site-ca", caOpts("Site CA"), true); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a", "b", "c"} {
		if _, err := s.Issue(n, "site-ca", issueOpts(n)); err != nil {
			t.Fatal(err)
		}
	}
	sn, _ := s.Load()
	idx := sn.CA("site-ca").Index
	if _, err := s.Revoke("site-ca", idx.Issued[1].Serial, 1); err != nil {
		t.Fatal(err)
	}
	before := revokedSerials(t, s, "site-ca")
	if len(before) != 1 {
		t.Fatalf("revoked: %v", before)
	}
	sn, _ = s.Load()
	old := sn.CA("site-ca").CRL
	if got := old.NextUpdate.Sub(old.ThisUpdate); got != CRLValidity {
		t.Errorf("CRL valid for %v, want %v", got, CRLValidity)
	}
	crlFile := filepath.Join(s.x509crl(), "site-ca.crl")
	oldBytes, _ := os.ReadFile(crlFile)

	// Outside the window: nothing is due.
	at = now.Add(CRLValidity - CRLRenewBefore - day)
	sn, _ = s.Load()
	if due := sn.CRLsDue(at, CRLRenewBefore); len(due) != 0 {
		t.Fatalf("due a day before its window: %v", due)
	}
	if b, _ := os.ReadFile(crlFile); !bytes.Equal(b, oldBytes) {
		t.Fatal("the CRL changed outside its window")
	}

	// In the window: due, and signed again.
	at = now.Add(CRLValidity - CRLRenewBefore + day)
	sn, _ = s.Load()
	if due := sn.CRLsDue(at, CRLRenewBefore); !reflect.DeepEqual(due, []string{"site-ca"}) {
		t.Fatalf("due: %v", due)
	}
	if _, err := s.GenerateCRL("site-ca"); err != nil {
		t.Fatal(err)
	}
	sn, _ = s.Load()
	ca := sn.CA("site-ca")
	crl := ca.CRL
	if crl.Number.Cmp(old.Number) <= 0 {
		t.Errorf("CRL number %v after %v", crl.Number, old.Number)
	}
	if !crl.ThisUpdate.Equal(at.Truncate(time.Second)) || !crl.NextUpdate.Equal(at.Add(CRLValidity).Truncate(time.Second)) {
		t.Errorf("dates %v to %v", crl.ThisUpdate, crl.NextUpdate)
	}
	if err := crl.CheckSignatureFrom(ca.Cert); err != nil {
		t.Errorf("signature: %v", err)
	}
	if after := revokedSerials(t, s, "site-ca"); !reflect.DeepEqual(after, before) {
		t.Errorf("revoked %v, was %v", after, before)
	}
	own, _ := os.ReadFile(filepath.Join(s.caDir("site-ca"), "crl.pem"))
	fed, _ := os.ReadFile(crlFile)
	if !bytes.Contains(fed, own) {
		t.Error("the CA's copy and the IKE daemons' copy differ")
	}
	if due := sn.CRLsDue(at, CRLRenewBefore); len(due) != 0 {
		t.Errorf("still due after signing: %v", due)
	}
}

// What is never due: a CA still waiting for its certificate, and one whose
// certificate has expired. A CA with no CRL at all is due.
func TestCRLsDueLeavesOut(t *testing.T) {
	at := now
	s := clockStore(t, &at)
	for _, n := range []string{"live", "bare"} {
		if _, err := s.CreateRootCA(n, caOpts(n), false); err != nil {
			t.Fatal(err)
		}
	}
	short := caOpts("short")
	short.Validity = 10 * day
	if _, err := s.CreateRootCA("short", short, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateCACSR("pending", caOpts("pending")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(s.x509crl(), "bare.crl")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(s.caDir("bare"), "crl.pem")); err != nil {
		t.Fatal(err)
	}
	at = now.Add(80 * day)
	sn, _ := s.Load()
	if due := sn.CRLsDue(at, CRLRenewBefore); !reflect.DeepEqual(due, []string{"bare", "live"}) {
		t.Errorf("due: %v", due)
	}
}

// The Expiring list holds the CRL of a CA of the gateway that nears its
// next update (D342), once, also when the CA is trusted; not one that
// outlives its CA, whose own expiry is listed.
func TestExpiringListsOwnCRL(t *testing.T) {
	at := now
	s := clockStore(t, &at)
	if _, err := s.CreateRootCA("site-ca", caOpts("Site CA"), true); err != nil {
		t.Fatal(err)
	}
	short := caOpts("short")
	short.Validity = 40 * day
	if _, err := s.CreateRootCA("short", short, false); err != nil {
		t.Fatal(err)
	}
	sn, _ := s.Load()
	if got := sn.Expiring(now, 30*day); len(got) != 0 {
		t.Errorf("a fresh CRL is listed: %+v", got)
	}
	later := now.Add(CRLValidity - 5*day)
	sn, _ = s.Load()
	got := sn.Expiring(later, 30*day)
	want := []ExpiryItem{
		{Kind: KindCA, Name: "short", At: sn.CA("short").Cert.NotAfter},
		{Kind: KindOwnCRL, Name: "site-ca", At: sn.CA("site-ca").CRL.NextUpdate},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expiring =\n%+v\nwant\n%+v", got, want)
	}
}
