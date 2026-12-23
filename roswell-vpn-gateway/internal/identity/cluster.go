// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// What a gateway's identity needs when two gateways form a cluster
// (SPEC §8.4): the new member takes a gateway certificate from the
// established gateway's ClusterCA, then that CA itself.

const fileNewKey = "gateway.key.new" // the key of a certificate request that is out

// Loaded is a gateway's identity as it is on disk.
type Loaded struct {
	UUID    string
	CA      *x509.Certificate
	Gateway *x509.Certificate
	// HasCAKey is false on a new member between taking its certificate
	// and being given the cluster's CA key.
	HasCAKey bool
}

// Load reads the identity without making or changing anything.
func Load(stateDir string) (*Loaded, error) {
	dir := filepath.Join(stateDir, Dir)
	uuid, err := readUUID(dir)
	if err != nil {
		return nil, err
	}
	ca, err := readCert(dir, fileCACert)
	if err != nil {
		return nil, err
	}
	gw, _, err := load(dir, fileGWCert, fileGWKey)
	if err != nil {
		return nil, err
	}
	_, kerr := os.Stat(filepath.Join(dir, fileCAKey))
	return &Loaded{UUID: uuid, CA: ca, Gateway: gw, HasCAKey: kerr == nil}, nil
}

func readCert(dir, name string) (*x509.Certificate, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	return parseCert(b, name)
}

func parseCert(pemText []byte, what string) (*x509.Certificate, error) {
	blk, _ := pem.Decode(pemText)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s is not a certificate in PEM format", what)
	}
	return x509.ParseCertificate(blk.Bytes)
}

// Paths returns where the gateway certificate, its key and the ClusterCA
// certificate are, for a process that is handed them as open files.
func Paths(stateDir string) (gwCert, gwKey, caCert string) {
	dir := filepath.Join(stateDir, Dir)
	return filepath.Join(dir, fileGWCert), filepath.Join(dir, fileGWKey), filepath.Join(dir, fileCACert)
}

// NewRequest makes a new key for this gateway and returns a certificate
// request for it that carries the gateway's UUID. The key is kept aside
// until Install is given the certificate; the gateway's present
// certificate and key are untouched.
func NewRequest(stateDir string) ([]byte, error) {
	dir := filepath.Join(stateDir, Dir)
	uuid, err := readUUID(dir)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	uri, err := url.Parse(uuidURIPrefix + uuid)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "gateway " + uuid}, URIs: []*url.URL{uri}, SignatureAlgorithm: x509.ECDSAWithSHA256}, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeFile(dir, fileNewKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// IssueFor has this gateway's ClusterCA issue a gateway certificate for
// another gateway's request. It returns the certificate, the ClusterCA
// certificate, and the UUID the request was for. The request must be
// signed with its own key and carry exactly one gateway UUID, which must
// not be this gateway's.
func IssueFor(stateDir string, csrPEM []byte, now time.Time) (certPEM, caPEM []byte, uuid string, err error) {
	dir := filepath.Join(stateDir, Dir)
	blk, _ := pem.Decode(csrPEM)
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return nil, nil, "", errors.New("the data is not a certificate request")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, nil, "", fmt.Errorf("certificate request: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, "", fmt.Errorf("the certificate request is not signed with its own key: %w", err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, nil, "", errors.New("the certificate request must contain an ECDSA P-256 key")
	}
	if len(csr.URIs) != 1 || len(csr.DNSNames)+len(csr.IPAddresses)+len(csr.EmailAddresses) != 0 {
		return nil, nil, "", errors.New("the certificate request must name one gateway UUID and nothing else")
	}
	uuid = uuidOfURIs(csr.URIs)
	own, err := readUUID(dir)
	if err != nil {
		return nil, nil, "", err
	}
	if !validUUID(uuid) || uuid == own {
		return nil, nil, "", errors.New("the certificate request does not contain the UUID of a different gateway")
	}
	ca, caKey, err := load(dir, fileCACert, fileCAKey)
	if err != nil {
		return nil, nil, "", fmt.Errorf("this gateway cannot issue a certificate: %w", err)
	}
	var serial *big.Int
	for i := 0; i < serialAttempts; i++ {
		if serial, err = decimalSerial(); err != nil {
			return nil, nil, "", err
		}
		if serial.Cmp(ca.SerialNumber) != 0 {
			break
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: CertPrefix + serial.String()},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(CertLifetime),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		URIs:                  csr.URIs,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		return nil, nil, "", err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), uuid, nil
}

func uuidOfURIs(uris []*url.URL) string {
	return uuidOf(&x509.Certificate{URIs: uris})
}

// Install puts a certificate from another gateway's ClusterCA in place of
// this gateway's own: the certificate must be for the key NewRequest made,
// carry this gateway's UUID, and be issued by the given CA. This gateway's
// install-time ClusterCA, certificate and key are replaced (SPEC §8.4
// step 10); the CA's key is not here yet and comes with InstallCAKey.
func Install(stateDir string, certPEM, caPEM []byte, now time.Time) error {
	dir := filepath.Join(stateDir, Dir)
	cert, err := parseCert(certPEM, "the certificate")
	if err != nil {
		return err
	}
	ca, err := parseCert(caPEM, "the CA certificate")
	if err != nil {
		return err
	}
	if !ca.IsCA || ca.Subject.CommonName != CAName {
		return fmt.Errorf("the CA certificate is not a %s", CAName)
	}
	if err := cert.CheckSignatureFrom(ca); err != nil {
		return fmt.Errorf("the certificate was not issued by that CA: %w", err)
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return errors.New("the certificate is not valid now. Make sure that the clocks of the two gateways are correct")
	}
	uuid, err := readUUID(dir)
	if err != nil {
		return err
	}
	if uuidOf(cert) != uuid {
		return errors.New("the certificate is for another gateway")
	}
	kb, err := os.ReadFile(filepath.Join(dir, fileNewKey))
	if err != nil {
		return fmt.Errorf("there is no open certificate request: %w", err)
	}
	kblk, _ := pem.Decode(kb)
	if kblk == nil {
		return errors.New("the stored key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(kblk.Bytes)
	if err != nil {
		return err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	pub, ok2 := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ok2 || !pub.Equal(&key.PublicKey) {
		return errors.New("the certificate is not for the key of the request of this gateway")
	}
	// A CA made here that was not put in place yet is none of this cluster's:
	// the next start would put it over what follows (D365).
	if err := dropNext(stateDir); err != nil {
		return err
	}
	// The key first, so that a certificate never lies without its key;
	// the old CA key goes, as it belongs to a CA that is no longer used.
	if err := writeFile(dir, fileGWKey, kb); err != nil {
		return err
	}
	if err := writeFile(dir, fileGWCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})); err != nil {
		return err
	}
	if err := writeFile(dir, fileCACert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, fileCAKey))
	return os.Remove(filepath.Join(dir, fileNewKey))
}

// CAKey returns the ClusterCA's private key in PEM form, for the other
// member of the cluster, which holds the same CA (SPEC §8.4 step 10).
func CAKey(stateDir string) ([]byte, error) {
	return os.ReadFile(filepath.Join(stateDir, Dir, fileCAKey))
}

// InstallCAKey stores the cluster's CA key after checking that it is the
// key of the ClusterCA certificate this gateway holds.
func InstallCAKey(stateDir string, keyPEM []byte) error {
	dir := filepath.Join(stateDir, Dir)
	ca, err := readCert(dir, fileCACert)
	if err != nil {
		return err
	}
	blk, _ := pem.Decode(keyPEM)
	if blk == nil {
		return errors.New("the CA key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	pub, ok2 := ca.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ok2 || !pub.Equal(&key.PublicKey) {
		return fmt.Errorf("the key is not the key of the %s of this gateway", CAName)
	}
	return writeFile(dir, fileCAKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: blk.Bytes}))
}

// NewClusterCA replaces this gateway's ClusterCA and gateway certificate by
// new ones (D361). Both members of a cluster hold the ClusterCA's key, and
// a member is known by a certificate of it alone: a gateway that was a
// member once could make itself any member of whatever is built on the same
// CA. The gateway's UUID and its web certificate stay.
//
// The new files are made beside the old ones first. Cut short before they
// are all there, nothing has changed; after that, Recover goes on with it.
func NewClusterCA(stateDir string, now time.Time) error {
	uuid, err := readUUID(filepath.Join(stateDir, Dir))
	if err != nil {
		return err
	}
	next := filepath.Join(stateDir, dirNext)
	making := next + ".making"
	if err := os.RemoveAll(making); err != nil {
		return err
	}
	if err := os.Mkdir(making, 0o700); err != nil {
		return err
	}
	ca, key, err := newCA(making, now)
	if err != nil {
		return err
	}
	if _, err := newGatewayCert(making, uuid, ca, key, now); err != nil {
		return err
	}
	// One of before that was put in place in part is kept until now: until
	// then it is the only whole one.
	if err := os.RemoveAll(next); err != nil {
		return err
	}
	if err := os.Rename(making, next); err != nil {
		return err
	}
	return Recover(stateDir)
}

const dirNext = Dir + ".next"

// dropNext forgets a ClusterCA that NewClusterCA made and that is not in
// place yet, when another takes this gateway's place.
func dropNext(stateDir string) error { return os.RemoveAll(filepath.Join(stateDir, dirNext)) }

// Recover puts a ClusterCA that NewClusterCA has made in place, when there
// is one: vgwd calls it when it starts, before it reads the identity.
func Recover(stateDir string) error {
	dir, next := filepath.Join(stateDir, Dir), filepath.Join(stateDir, dirNext)
	if _, err := os.Stat(next); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	for _, f := range []string{fileCAKey, fileCACert, fileGWKey, fileGWCert} {
		b, err := os.ReadFile(filepath.Join(next, f))
		if err != nil {
			return err
		}
		if err := writeFile(dir, f, b); err != nil {
			return err
		}
	}
	// A request to join that is still out is for the certificate of before.
	_ = os.Remove(filepath.Join(dir, fileNewKey))
	return os.RemoveAll(next)
}

// Fingerprint is the SHA-256 fingerprint of a certificate, as the gateway
// prints it.
func Fingerprint(c *x509.Certificate) string { return fingerprint(c) }

// UUIDOf is the gateway UUID a certificate carries, or "".
func UUIDOf(c *x509.Certificate) string { return uuidOf(c) }

// ExportCA returns the ClusterCA's certificate and private key, PEM, for
// the gateway bundle (SPEC §8.10).
func ExportCA(stateDir string) (cert, key []byte, err error) {
	dir := filepath.Join(stateDir, Dir)
	if cert, err = os.ReadFile(filepath.Join(dir, fileCACert)); err != nil {
		return nil, nil, err
	}
	key, err = os.ReadFile(filepath.Join(dir, fileCAKey))
	return cert, key, err
}

// TakeOver makes this machine the gateway of a bundle (SPEC §8.10): it
// takes the UUID and the ClusterCA of the gateway the bundle was made on,
// and is issued a new gateway certificate that carries that UUID. The web
// certificate stays. What was there is kept beside it, once, in
// "identity.before". Nothing is changed when the bundle's CA and key do
// not belong together.
func TakeOver(stateDir, uuid string, caCert, caKey []byte, now time.Time) error {
	if !validUUID(uuid) {
		return errors.New("the bundle does not contain a gateway UUID")
	}
	cb, _ := pem.Decode(caCert)
	kb, _ := pem.Decode(caKey)
	if cb == nil || kb == nil {
		return errors.New("the bundle's ClusterCA is not PEM")
	}
	ca, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return fmt.Errorf("the bundle's ClusterCA: %w", err)
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return fmt.Errorf("the bundle's ClusterCA key: %w", err)
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(ca.PublicKey) {
		return errors.New("the bundle's ClusterCA key is not the key of its ClusterCA")
	}
	if err := dropNext(stateDir); err != nil {
		return err
	}
	dir := filepath.Join(stateDir, Dir)
	before := filepath.Join(stateDir, Dir+".before")
	if err := os.RemoveAll(before); err != nil {
		return err
	}
	if err := os.MkdirAll(before, 0o700); err != nil {
		return err
	}
	for _, f := range []string{fileUUID, fileCACert, fileCAKey, fileGWCert, fileGWKey} {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
			if err := writeFile(before, f, b); err != nil {
				return err
			}
		}
	}
	if err := writeFile(dir, fileUUID, []byte(uuid+"\n")); err != nil {
		return err
	}
	if err := writeFile(dir, fileCACert, caCert); err != nil {
		return err
	}
	if err := writeFile(dir, fileCAKey, caKey); err != nil {
		return err
	}
	_, err = newGatewayCert(dir, uuid, ca, key, now)
	return err
}
