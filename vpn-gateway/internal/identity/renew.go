// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package identity

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// What Renew renewed.
const (
	RenewedGateway = "gateway"
	RenewedWeb     = "web"
)

// Due reports whether a certificate is half way through its life or
// further (D294): it is then renewed, so that a gateway that is off or
// cannot renew for a while still has a year in hand.
func Due(c *x509.Certificate, now time.Time) bool {
	return !now.Before(c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) / 2))
}

// Renew renews the gateway certificate and the web UI certificate that
// are half way through their lives (D294). Each keeps its key, its subject,
// its names and the gateway's UUID, and gets a new serial and a new
// lifetime of CertLifetime from now: only the certificate file changes, in
// one atomic step, so that a certificate never stands beside a key that is
// not its own. The gateway certificate needs the cluster CA's key; a
// member that does not hold it says so in notes and keeps its certificate.
// The cluster CA itself is not renewed.
func Renew(stateDir string, now time.Time) (renewed, notes []string, err error) {
	dir := filepath.Join(stateDir, Dir)

	gw, gwKey, err := load(dir, fileGWCert, fileGWKey)
	if err != nil {
		return nil, nil, fmt.Errorf("gateway certificate: %w", err)
	}
	if Due(gw, now) {
		if _, serr := os.Stat(filepath.Join(dir, fileCAKey)); errors.Is(serr, fs.ErrNotExist) {
			notes = append(notes, fmt.Sprintf("the gateway certificate is half way through its life (valid until %s) and this member does not hold the %s's key to renew it",
				gw.NotAfter.Format("2006-01-02"), CAName))
		} else {
			ca, caKey, err := load(dir, fileCACert, fileCAKey)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", CAName, err)
			}
			if err := gw.CheckSignatureFrom(ca); err != nil {
				return nil, nil, fmt.Errorf("the gateway certificate was not issued by this %s: %w", CAName, err)
			}
			if _, err := reissue(dir, fileGWCert, gw, gwKey, ca, caKey, now); err != nil {
				return nil, nil, fmt.Errorf("gateway certificate: %w", err)
			}
			renewed = append(renewed, RenewedGateway)
		}
	}

	web, webKey, err := load(dir, fileWebCert, fileWebKey)
	if err != nil {
		return renewed, notes, fmt.Errorf("web UI certificate: %w", err)
	}
	if Due(web, now) {
		// Self-signed: its own key signs it.
		if _, err := reissue(dir, fileWebCert, web, webKey, nil, webKey, now); err != nil {
			return renewed, notes, fmt.Errorf("web UI certificate: %w", err)
		}
		renewed = append(renewed, RenewedWeb)
	}
	return renewed, notes, nil
}

// reissue writes old again with a new serial and lifetime, signed by
// signer under parent (nil: self-signed), for the same key.
func reissue(dir, certFile string, old *x509.Certificate, key *ecdsa.PrivateKey, parent *x509.Certificate, signer *ecdsa.PrivateKey, now time.Time) (*x509.Certificate, error) {
	serial, err := decimalSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               old.Subject,
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(CertLifetime),
		BasicConstraintsValid: true,
		KeyUsage:              old.KeyUsage,
		ExtKeyUsage:           old.ExtKeyUsage,
		DNSNames:              old.DNSNames,
		IPAddresses:           old.IPAddresses,
		URIs:                  old.URIs,
		SignatureAlgorithm:    old.SignatureAlgorithm,
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		return nil, err
	}
	if err := writeFile(dir, certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// WebCert returns the web UI certificate.
func WebCert(stateDir string) (*x509.Certificate, error) {
	return readCert(filepath.Join(stateDir, Dir), fileWebCert)
}
