// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package pkistore

import (
	"bytes"
	"crypto/x509"
	"math/big"
	"os"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/pki"
)

func root(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	c, _, err := pki.NewRootCA(caOpts(cn), now)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// keeps fails the test when do changes the trusted CA of that name, and
// when a refused import leaves anything of its own behind.
func keeps(t *testing.T, s *Store, anchor, imported string, do func() error) {
	t.Helper()
	before, err := os.ReadFile(s.AnchorPath(anchor))
	if err != nil {
		t.Fatal(err)
	}
	if err := do(); err == nil {
		t.Errorf("an import over the trusted CA %s was accepted", anchor)
	}
	if after, _ := os.ReadFile(s.AnchorPath(anchor)); !bytes.Equal(before, after) {
		t.Errorf("the trusted CA %s was replaced", anchor)
	}
	sn, _ := s.Load()
	if c := sn.Cert(imported); sn.Anchor(imported) != nil || c != nil && c.Cert != nil {
		t.Errorf("the refused import left %s behind", imported)
	}
}

// The further certificates of a chain get names made from the first one's.
// A trusted CA that has such a name stays what it is: LDAP, a VPN
// Connection or a syslog server may be trusting it (D359).
func TestAChainReplacesNoTrustedCA(t *testing.T) {
	s := newStore(t)
	for _, n := range []string{"corp-2", "gw-chain1", "req-chain1"} {
		if _, err := s.ImportAnchor(n, pki.CertPEM(root(t, "Kept "+n))); err != nil {
			t.Fatal(err)
		}
	}
	keeps(t, s, "corp-2", "corp", func() error {
		_, err := s.ImportAnchor("corp", pki.CertPEM(root(t, "One"), root(t, "Two")))
		return err
	})

	// A certificate with its key.
	ca, caKey, err := pki.NewRootCA(caOpts("Issuer"), now)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(csr []byte) *x509.Certificate {
		t.Helper()
		req, err := pki.ParseCSR(csr)
		if err != nil {
			t.Fatal(err)
		}
		c, err := pki.SignCSR(ca, caKey, req, pki.IssueOptions{Validity: 24 * time.Hour}, big.NewInt(7), now)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	csr, err := pki.CreateCSR(key, pki.Subject{CN: "gw"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := pki.KeyPEM(key)
	cert := sign(csr)
	keeps(t, s, "gw-chain1", "gw", func() error {
		_, err := s.ImportCertKey("gw", pki.CertPEM(cert, ca), k, "", false)
		return err
	})

	// The signed certificate of a request made here: the request waits on.
	if csr, err = s.CreateCSR("req", pki.Subject{CN: "req"}, nil, pki.ECDSAP256); err != nil {
		t.Fatal(err)
	}
	signed := sign(csr)
	keeps(t, s, "req-chain1", "req", func() error {
		_, err := s.ImportSigned("req", pki.CertPEM(signed, ca))
		return err
	})
	if sn, _ := s.Load(); sn.Cert("req") == nil || !sn.Cert("req").Pending {
		t.Error("the request is gone")
	}
}

// The same certificate under the same name is nothing new: a renewed
// certificate comes with the chain the one before it came with (D359).
func TestAChainThatIsThereAlreadyIsAccepted(t *testing.T) {
	s := newStore(t)
	one, two := root(t, "One"), root(t, "Two")
	if _, err := s.ImportAnchor("corp-2", pki.CertPEM(two)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportAnchor("corp", pki.CertPEM(one, two)); err != nil {
		t.Errorf("refused: %v", err)
	}
	if sn, _ := s.Load(); sn.Anchor("corp") == nil || sn.Anchor("corp-2") == nil {
		t.Error("not both are there")
	}
}

// What comes after a certificate is stored as trusted CAs: anything else in
// there is refused (D359).
func TestAChainHoldsOnlyCAs(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateRootCA("ca", caOpts("CA"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Issue("a", "ca", issueOpts("a")); err != nil {
		t.Fatal(err)
	}
	sn, _ := s.Load()
	k, _ := os.ReadFile(s.KeyPath("a"))
	leaf := sn.Cert("a").Cert
	if _, err := s.ImportCertKey("b", pki.CertPEM(leaf, leaf), k, "", false); err == nil {
		t.Error("a certificate that is no CA was stored as a trusted CA")
	}
	if sn, _ := s.Load(); sn.Cert("b") != nil || sn.Anchor("b-chain1") != nil {
		t.Error("the refused import left something behind")
	}
}
