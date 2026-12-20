// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package pkistore

import (
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/model"
	"roswell-vpn-gateway/internal/pki"
)

var now = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)

func newStore(t *testing.T) *Store {
	dir := t.TempDir()
	return &Store{SwanctlDir: filepath.Join(dir, "swanctl"), ToolDir: filepath.Join(dir, "tool"), Now: func() time.Time { return now }}
}

func caOpts(cn string) pki.CAOptions {
	return pki.CAOptions{Subject: pki.Subject{CN: cn, O: "Lab"}, KeyType: pki.ECDSAP256, Validity: 3650 * 24 * time.Hour, PathLen: -1}
}

func issueOpts(cn string, sans ...string) pki.IssueOptions {
	return pki.IssueOptions{Subject: pki.Subject{CN: cn}, SANs: sans, KeyType: pki.ECDSAP256, Validity: 730 * 24 * time.Hour, Usage: pki.Usage{ServerAuth: true}}
}

func perm(t *testing.T, p string) os.FileMode {
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func kinds(e []Effect) string {
	var k []string
	for _, x := range e {
		k = append(k, x.Kind)
	}
	return strings.Join(k, ",")
}

func TestCALifecycleIssueRevokeDelete(t *testing.T) {
	s := newStore(t)
	eff, err := s.CreateRootCA("lab-root", caOpts("Lab Root"), true)
	if err != nil {
		t.Fatal(err)
	}
	if kinds(eff) != "ca,crl" {
		t.Errorf("root effects = %s", kinds(eff))
	}
	dir := s.caDir("lab-root")
	for _, f := range []string{"ca.pem", "ca.key", "serial", "index.json", "crl.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if perm(t, dir) != 0o700 || perm(t, filepath.Join(dir, "ca.key")) != 0o600 {
		t.Errorf("CA dir/key modes %o %o", perm(t, dir), perm(t, filepath.Join(dir, "ca.key")))
	}
	anchor, _ := os.ReadFile(s.AnchorPath("lab-root"))
	if !strings.HasPrefix(string(anchor), model.ManagedHeader) {
		t.Errorf("trusted copy lacks the MANAGED header")
	}

	if _, err := s.CreateIntermediateCA("lab-issuing", "lab-root", caOpts("Lab Issuing"), false); err != nil {
		t.Fatal(err)
	}
	eff, err = s.Issue("gw1", "lab-issuing", issueOpts("gw1.lab.example", "172.30.101.101"))
	if err != nil {
		t.Fatal(err)
	}
	if kinds(eff) != "cert,key" || perm(t, filepath.Join(s.private(), "gw1.pem")) != 0o600 {
		t.Errorf("issue effects %s", kinds(eff))
	}
	if _, err := s.Issue("gw1", "lab-root", issueOpts("again")); err == nil {
		t.Errorf("duplicate name accepted")
	}
	if _, err := s.Issue("lab-root", "lab-root", issueOpts("clash")); err == nil {
		t.Errorf("certificate named like a CA accepted")
	}

	sn, err := s.Load()
	if err != nil || len(sn.Errors) > 0 {
		t.Fatalf("load: %v %v", err, sn.Errors)
	}
	c := sn.Cert("gw1")
	if c == nil || !c.HasKey || !c.Managed || c.IssuedBy != "lab-issuing" {
		t.Fatalf("gw1 = %+v", c)
	}
	root, mid := sn.CA("lab-root"), sn.CA("lab-issuing")
	if root.Kind != "Root" || !root.Trusted || mid.Kind != "Intermediate" || mid.Trusted || len(mid.Chain) != 1 {
		t.Errorf("CAs: root %s/%v mid %s/%v chain %d", root.Kind, root.Trusted, mid.Kind, mid.Trusted, len(mid.Chain))
	}
	if err := pki.Verify(c.Cert, []*x509.Certificate{mid.Cert}, []*x509.Certificate{root.Cert}, now); err != nil {
		t.Errorf("issued chain invalid: %v", err)
	}
	if len(root.Index.Issued) != 1 || len(mid.Index.Issued) != 1 {
		t.Errorf("index entries root %d mid %d", len(root.Index.Issued), len(mid.Index.Issued))
	}

	// Revoke: the CRL lists the serial and is published for charon.
	serial := mid.Index.Issued[0].Serial
	eff, err = s.Revoke("lab-issuing", serial, 1)
	if err != nil || kinds(eff) != "crl" {
		t.Fatalf("revoke: %v %s", err, kinds(eff))
	}
	data, _ := os.ReadFile(filepath.Join(s.x509crl(), "lab-issuing.crl"))
	crl, err := pki.ParseCRL([]byte(strings.SplitN(string(data), "\n", 2)[1]))
	if err != nil || len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(c.Cert.SerialNumber) != 0 {
		t.Errorf("CRL does not list the revoked serial: %v", err)
	}
	if _, err := s.Revoke("lab-issuing", "FFFF", 1); err == nil {
		t.Errorf("unknown serial revoked")
	}

	eff, err = s.DeleteCert("gw1")
	if err != nil || kinds(eff) != "reload" {
		t.Errorf("delete: %v", err)
	}
	if sn, _ := s.Load(); sn.Cert("gw1") != nil {
		t.Errorf("gw1 still there")
	}
	if _, err := s.SetTrusted("lab-root", false); err != nil {
		t.Fatal(err)
	}
	if sn, _ := s.Load(); sn.Anchor("lab-root") != nil || sn.CA("lab-root").Trusted {
		t.Errorf("untrust did not remove the x509ca copy")
	}
	if _, err := s.DeleteCA("lab-issuing"); err != nil {
		t.Fatal(err)
	}
}

func TestExternalCAViaCSR(t *testing.T) {
	s := newStore(t)
	csr, err := s.CreateCACSR("sub-ca", caOpts("Sub CA"))
	if err != nil {
		t.Fatal(err)
	}
	if sn, _ := s.Load(); sn.CA("sub-ca").Kind != "CSR pending" {
		t.Fatalf("pending CA not listed")
	}
	if _, err := s.Issue("x", "sub-ca", issueOpts("x")); err == nil {
		t.Errorf("a pending CA must not issue")
	}
	// An "outside" CA signs the request.
	ext, extKey, _ := pki.NewRootCA(caOpts("Corporate Root"), now)
	req, _ := pki.ParseCSR(csr)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: req.Subject, NotBefore: now, NotAfter: now.Add(1000 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(nilReader{}, tmpl, ext, req.PublicKey, extKey)
	if err != nil {
		t.Fatal(err)
	}
	signed, _ := x509.ParseCertificate(der)
	if _, err := s.ImportCACert("sub-ca", pki.CertPEM(ext), true); err == nil {
		t.Errorf("a certificate for another key was accepted")
	}
	if _, err := s.ImportCACert("sub-ca", pki.CertPEM(signed, ext), true); err != nil {
		t.Fatal(err)
	}
	sn, _ := s.Load()
	if ca := sn.CA("sub-ca"); ca.Kind != "Intermediate" || len(ca.Chain) != 1 || !ca.Trusted {
		t.Errorf("imported CA = %+v", ca)
	}
	if _, err := s.Issue("gw", "sub-ca", issueOpts("gw")); err != nil {
		t.Errorf("completed CA cannot issue: %v", err)
	}
}

type nilReader struct{}

func (nilReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = byte(i)
	}
	return len(b), nil
}

func TestCSRImportsAndExports(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateRootCA("ca", caOpts("CA"), true); err != nil {
		t.Fatal(err)
	}
	// Local CSR, signed by "someone", imported back.
	csr, err := s.CreateCSR("site2", pki.Subject{CN: "site2"}, []string{"172.30.102.102"}, pki.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	sn, _ := s.Load()
	if c := sn.Cert("site2"); c == nil || !c.Pending || !c.HasKey {
		t.Fatalf("pending request not listed: %+v", c)
	}
	if out, err := s.Export("site2", ExportCSR, ""); err != nil || string(out) != string(csr) {
		t.Errorf("CSR export: %v", err)
	}
	caCert, caKey, _, _ := s.caKey("ca")
	req, _ := pki.ParseCSR(csr)
	signed, _ := pki.SignCSR(caCert, caKey, req, pki.IssueOptions{Validity: 24 * time.Hour}, big.NewInt(50), now)
	eff, err := s.ImportSigned("site2", pki.CertPEM(signed))
	if err != nil || !strings.Contains(kinds(eff), "cert") {
		t.Fatalf("import signed: %v", err)
	}
	sn, _ = s.Load()
	if c := sn.Cert("site2"); c.Pending || c.Cert == nil {
		t.Errorf("still pending after import")
	}
	// PKCS#12 export → import under another name.
	p12, err := s.Export("site2", ExportP12, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Export("site2", ExportP12, ""); err == nil {
		t.Errorf("PKCS#12 without passphrase allowed")
	}
	if _, err := s.ImportCertKey("site2-copy", p12, nil, "pw", true); err != nil {
		t.Fatalf("PKCS#12 import: %v", err)
	}
	chain, _ := s.Export("site2", ExportChain, "")
	if certs, _ := pki.ParseCerts(chain); len(certs) != 2 {
		t.Errorf("chain export has %d certificates", len(certs))
	}
	// PEM cert + key import; a mismatching key is refused.
	k, _ := os.ReadFile(filepath.Join(s.private(), "site2.pem"))
	if _, err := s.ImportCertKey("bad", pki.CertPEM(caCert), k, "", false); err == nil {
		t.Errorf("mismatching key accepted")
	}
	// Peer certificate (no key) and trusted CA with CRL.
	if _, err := s.ImportPeerCert("peer", pki.CertPEM(signed)); err != nil {
		t.Fatal(err)
	}
	other, otherKey, _ := pki.NewRootCA(caOpts("Partner Root"), now)
	if _, err := s.ImportAnchor("partner", pki.CertPEM(other)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportAnchor("leaf-as-ca", pki.CertPEM(signed)); err == nil {
		t.Errorf("a leaf certificate imported as trusted CA")
	}
	crl, _ := pki.CRL(other, otherKey, nil, 1, now, now.Add(time.Hour))
	if _, err := s.ImportCRL("partner", crl); err != nil {
		t.Errorf("CRL import: %v", err)
	}
	if _, err := s.ImportCRL("ca", crl); err == nil {
		t.Errorf("CRL signed by another CA accepted")
	}
	sn, _ = s.Load()
	if p := sn.Cert("peer"); p.HasKey || p.IssuedBy != "ca" {
		t.Errorf("peer cert = %+v", p)
	}
	if a := sn.Anchor("partner"); a == nil || a.CRL == nil {
		t.Errorf("partner anchor/CRL missing")
	}
}

func TestUnmanagedFilesAreNeverTouched(t *testing.T) {
	s := newStore(t)
	_ = os.MkdirAll(s.x509(), 0o755)
	foreign := []byte("-----BEGIN CERTIFICATE-----\nnot ours\n-----END CERTIFICATE-----\n")
	_ = os.WriteFile(s.CertPath("admin"), foreign, 0o644)
	if _, err := s.DeleteCert("admin"); err == nil {
		t.Errorf("unmanaged certificate deleted")
	}
	if err := put(s.CertPath("admin"), []byte("x"), 0o644); err == nil {
		t.Errorf("unmanaged certificate overwritten")
	}
	data, _ := os.ReadFile(s.CertPath("admin"))
	if string(data) != string(foreign) {
		t.Errorf("unmanaged file changed")
	}
	sn, _ := s.Load()
	if len(sn.Errors) != 1 {
		t.Errorf("unreadable foreign file should be reported, got %v", sn.Errors)
	}
	// Said in words of this product's, not of the one the code came from.
	for _, err := range []error{put(s.CertPath("admin"), nil, 0o644), remove(s.CertPath("admin"))} {
		if err == nil || strings.Contains(err.Error(), "swanctl-tui") || !strings.Contains(err.Error(), "was not written by the gateway") {
			t.Errorf("%v", err)
		}
	}
}

func TestExpiringAndEnv(t *testing.T) {
	s := newStore(t)
	_, _ = s.CreateRootCA("ca", caOpts("CA"), true)
	o := issueOpts("soon", "10.0.0.1")
	o.Validity = 10 * 24 * time.Hour
	_, _ = s.Issue("soon", "ca", o)
	_, _ = s.Issue("later", "ca", issueOpts("later"))
	sn, _ := s.Load()
	// A trusted CA whose CRL must be refreshed in 5 days, one whose CRL
	// has no next update (it never goes stale), and one long valid.
	far := &x509.Certificate{NotAfter: now.Add(5 * 365 * 24 * time.Hour)}
	sn.Anchors = append(sn.Anchors,
		Anchor{Name: "peer-ca", Cert: far, CRL: &x509.RevocationList{NextUpdate: now.Add(5 * 24 * time.Hour)}},
		Anchor{Name: "still-ca", Cert: far, CRL: &x509.RevocationList{}},
		Anchor{Name: "old-ca", Cert: &x509.Certificate{NotAfter: now.Add(-24 * time.Hour)}})
	got := sn.Expiring(now, 30*24*time.Hour)
	want := []ExpiryItem{
		{Kind: KindTrustedCA, Name: "old-ca", At: now.Add(-24 * time.Hour)},
		{Kind: KindCRL, Name: "peer-ca", At: now.Add(5 * 24 * time.Hour)},
		{Kind: KindCert, Name: "soon", At: sn.Cert("soon").Cert.NotAfter},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expiring =\n%+v\nwant\n%+v", got, want)
	}
}

// Each list offers only the formats that work for it: a root CA has no chain
// and never its key, an intermediate exports up to the root, DER is the raw
// certificate, and a trusted CA exports its certificate.
func TestExportFormatsPerObject(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateRootCA("root", caOpts("Root"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateIntermediateCA("issuing", "root", caOpts("Issuing"), false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Issue("gw1", "issuing", issueOpts("gw1.lab.example")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateCSR("pend", pki.Subject{CN: "pend"}, nil, pki.ECDSAP256); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		src  Source
		name string
		want string
	}{
		{SrcCA, "root", "certificate,certificate (DER)"},
		{SrcCA, "issuing", "certificate,certificate + chain,certificate (DER)"},
		{SrcAnchor, "root", "certificate,certificate (DER)"},
		{SrcCert, "gw1", "certificate,certificate + chain,certificate (DER),PKCS#12 with key"},
		{SrcCert, "pend", "request (CSR)"},
		{SrcCert, "nope", ""},
	} {
		if got := strings.Join(s.ExportFormats(c.src, c.name), ","); got != c.want {
			t.Errorf("%v %s: %s, want %s", c.src, c.name, got, c.want)
		}
	}
	if _, err := s.ExportFrom(SrcCA, "root", ExportP12, "x"); err == nil {
		t.Errorf("a CA's key was exported")
	}
	if _, err := s.ExportFrom(SrcCA, "root", ExportChain, ""); err == nil {
		t.Errorf("a root CA exported a chain")
	}
	chain, err := s.ExportFrom(SrcCA, "issuing", ExportChain, "")
	if err != nil {
		t.Fatal(err)
	}
	certs, err := pki.ParseCerts(chain)
	if err != nil || len(certs) != 2 || certs[0].Subject.CommonName != "Issuing" || certs[1].Subject.CommonName != "Root" {
		t.Fatalf("chain: %v %v", err, certs)
	}
	for _, src := range []Source{SrcCA, SrcAnchor} {
		der, err := s.ExportFrom(src, "root", ExportDER, "")
		if err != nil {
			t.Fatal(err)
		}
		if c, err := x509.ParseCertificate(der); err != nil || c.Subject.CommonName != "Root" {
			t.Errorf("%v DER: %v", src, err)
		}
	}
	if der, _ := s.ExportFrom(SrcCert, "gw1", ExportDER, ""); der == nil {
		t.Errorf("no DER for gw1")
	} else if _, err := x509.ParseCertificate(der); err != nil {
		t.Errorf("gw1 DER: %v", err)
	}
}

// The CA to issue from is a name, never a path (D293): a CA kept outside
// the store's directory of CAs cannot be reached by one.
func TestTheIssuingCAIsAName(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateRootCA("lab-root", caOpts("Lab Root"), true); err != nil {
		t.Fatal(err)
	}
	// A CA one directory up, as an old store or a copy would leave it.
	if err := os.Rename(s.caDir("lab-root"), filepath.Join(s.caRoot(), "..", "moved")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../moved", "..", "./lab-root", ""} {
		if _, err := s.Issue("c", name, pki.IssueOptions{Subject: pki.Subject{CN: "c"}, KeyType: pki.ECDSAP256, Validity: time.Hour}); err == nil {
			t.Errorf("issued from %q", name)
		}
	}
}
