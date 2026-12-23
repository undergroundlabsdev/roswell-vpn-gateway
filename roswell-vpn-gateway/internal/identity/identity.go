// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package identity creates, once, what makes this machine a gateway of its
// own (INSTALL §4): the gateway UUID, the Certificate Authority ClusterCA,
// the gateway certificate default-<serial> and the web UI certificate.
// Everything is kept in the local state directory, readable by root only.
//
// The product writes no cryptographic code (D11): keys, signatures and
// random numbers all come from Go's standard library.
package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Names and lifetimes (D27, D36, D44, D68).
const (
	Dir            = "identity"
	CAName         = "ClusterCA"
	CertPrefix     = "default-"
	CALifetime     = 20 * 365 * 24 * time.Hour
	CertLifetime   = 2 * 365 * 24 * time.Hour
	backdate       = 5 * time.Minute // tolerate a clock a little behind
	fileUUID       = "gateway-uuid"
	fileCACert     = "cluster-ca.crt"
	fileCAKey      = "cluster-ca.key"
	fileGWCert     = "gateway.crt"
	fileGWKey      = "gateway.key"
	fileWebCert    = "web.crt"
	fileWebKey     = "web.key"
	uuidURIPrefix  = "urn:uuid:"
	serialDigits   = 10
	serialAttempts = 20
)

// Identity is what Ensure found or made.
type Identity struct {
	UUID        string
	CA          *x509.Certificate
	Gateway     *x509.Certificate
	GatewayName string // default-<serial>
	Web         *x509.Certificate
	// Created lists what this call made, in words; empty on a re-run.
	Created []string
}

// WebFingerprint is the SHA-256 fingerprint of the web UI certificate, as
// printed at the end of the install so the admin can check it at first
// login (INSTALL §4.5).
func (i *Identity) WebFingerprint() string { return fingerprint(i.Web) }

// CAFingerprint tells two ClusterCAs of the same name apart (INSTALL §4.1).
func (i *Identity) CAFingerprint() string { return fingerprint(i.CA) }

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for j := 0; j < len(h); j += 2 {
		parts = append(parts, h[j:j+2])
	}
	return strings.Join(parts, ":")
}

// Host is what goes into the web UI certificate: the gateway's host name,
// its full name when it has a domain, and the addresses of its management
// interfaces (D355).
type Host struct {
	Name  string
	FQDN  string       // host name and domain, as /etc/hosts names this machine; empty without a domain
	Addrs []netip.Addr // management addresses, IPv4 and IPv6
}

// webNames are the DNS names of the web UI certificate: the host name and
// the full name, once each.
func (h Host) webNames() []string {
	name := h.Name
	if name == "" {
		name = "gateway"
	}
	out := []string{name}
	if f := strings.TrimSuffix(h.FQDN, "."); f != "" && !strings.EqualFold(f, name) {
		out = append(out, f)
	}
	return out
}

// webCN is the certificate's common name: the full name when there is one.
func (h Host) webCN() string {
	n := h.webNames()
	return n[len(n)-1]
}

// webIPs are the addresses of the web UI certificate: every management
// address but link-local and loopback ones, once each.
func (h Host) webIPs() []net.IP {
	var out []net.IP
	seen := map[netip.Addr]bool{}
	for _, a := range h.Addrs {
		a = a.Unmap()
		if a.IsValid() && !a.IsLinkLocalUnicast() && !a.IsLoopback() && !seen[a] {
			seen[a] = true
			out = append(out, net.IP(a.AsSlice()))
		}
	}
	return out
}

// Ensure makes whatever is missing under stateDir and returns the whole
// identity. Existing pieces are never replaced: the UUID and the ClusterCA
// are made once for the life of the gateway.
func Ensure(stateDir string, host Host, now time.Time) (*Identity, error) {
	dir := filepath.Join(stateDir, Dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	id := &Identity{}
	var err error

	// 1. The UUID comes first: the gateway certificate carries it.
	if id.UUID, err = readUUID(dir); errors.Is(err, fs.ErrNotExist) {
		if id.UUID, err = newUUID(); err != nil {
			return nil, err
		}
		if err = writeFile(dir, fileUUID, []byte(id.UUID+"\n")); err != nil {
			return nil, err
		}
		id.Created = append(id.Created, "gateway UUID "+id.UUID)
	} else if err != nil {
		return nil, err
	}

	// 2. ClusterCA: ECDSA P-384, 20 years.
	var caKey *ecdsa.PrivateKey
	id.CA, caKey, err = load(dir, fileCACert, fileCAKey)
	if errors.Is(err, fs.ErrNotExist) {
		if id.CA, caKey, err = newCA(dir, now); err != nil {
			return nil, err
		}
		id.Created = append(id.Created, "Certificate Authority "+CAName)
	} else if err != nil {
		return nil, err
	}

	// 3. Gateway certificate: ECDSA P-256, 2 years, issued by ClusterCA,
	// tied to the UUID.
	id.Gateway, _, err = load(dir, fileGWCert, fileGWKey)
	if errors.Is(err, fs.ErrNotExist) {
		if id.Gateway, err = newGatewayCert(dir, id.UUID, id.CA, caKey, now); err != nil {
			return nil, err
		}
		id.Created = append(id.Created, "gateway certificate "+id.Gateway.Subject.CommonName)
	} else if err != nil {
		return nil, err
	}
	id.GatewayName = id.Gateway.Subject.CommonName
	if got := uuidOf(id.Gateway); got != id.UUID {
		return nil, fmt.Errorf("the gateway certificate belongs to gateway %s, this gateway is %s", got, id.UUID)
	}
	if err := id.Gateway.CheckSignatureFrom(id.CA); err != nil {
		return nil, fmt.Errorf("the gateway certificate was not issued by this %s: %w", CAName, err)
	}

	// 4. Web UI certificate: self-signed, separate from ClusterCA.
	id.Web, _, err = load(dir, fileWebCert, fileWebKey)
	if errors.Is(err, fs.ErrNotExist) {
		if id.Web, err = newWebCert(dir, host, now); err != nil {
			return nil, err
		}
		id.Created = append(id.Created, "web interface certificate (self-signed)")
	} else if err != nil {
		return nil, err
	}
	return id, nil
}

func readUUID(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, fileUUID))
	if err != nil {
		return "", err
	}
	u := strings.TrimSpace(string(b))
	if !validUUID(u) {
		return "", fmt.Errorf("%s does not contain a UUID", fileUUID)
	}
	return u, nil
}

// newUUID returns a random (version 4) UUID.
func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

func validUUID(u string) bool {
	if len(u) != 36 {
		return false
	}
	for i, c := range u {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdef", c) {
				return false
			}
		}
	}
	return true
}

func uuidOf(c *x509.Certificate) string {
	for _, u := range c.URIs {
		if s := u.String(); strings.HasPrefix(s, uuidURIPrefix) {
			return strings.TrimPrefix(s, uuidURIPrefix)
		}
	}
	return ""
}

// decimalSerial returns a random number of exactly serialDigits decimal
// digits (D68).
func decimalSerial() (*big.Int, error) {
	low := new(big.Int).Exp(big.NewInt(10), big.NewInt(serialDigits-1), nil)
	span := new(big.Int).Mul(low, big.NewInt(9))
	n, err := rand.Int(rand.Reader, span)
	if err != nil {
		return nil, err
	}
	return n.Add(n, low), nil
}

func newCA(dir string, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: CAName},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(CALifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}
	cert, err := issue(dir, fileCACert, fileCAKey, tmpl, tmpl, key, key)
	return cert, key, err
}

func newGatewayCert(dir, uuid string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, now time.Time) (*x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	// One certificate is issued here, so any serial is unique within the
	// CA; the loop is for the day a list of issued serials exists.
	var serial *big.Int
	for i := 0; i < serialAttempts; i++ {
		if serial, err = decimalSerial(); err != nil {
			return nil, err
		}
		if serial.Cmp(ca.SerialNumber) != 0 {
			break
		}
	}
	uri, err := url.Parse(uuidURIPrefix + uuid)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: CertPrefix + serial.String()},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(CertLifetime),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		// Both: the inter-process API and the cluster channel use it at
		// either end of a mutual TLS connection (INSTALL §4.3).
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		URIs:               []*url.URL{uri},
		SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
	return issue(dir, fileGWCert, fileGWKey, tmpl, ca, key, caKey)
}

func newWebCert(dir string, host Host, now time.Time) (*x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host.webCN()},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(CertLifetime),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              host.webNames(),
		IPAddresses:           host.webIPs(),
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	return issue(dir, fileWebCert, fileWebKey, tmpl, tmpl, key, key)
}

// issue signs tmpl and writes the key first, then the certificate: a
// certificate file therefore always has its key beside it.
func issue(dir, certFile, keyFile string, tmpl, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeFile(dir, keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return nil, err
	}
	if err := writeFile(dir, certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// load reads a certificate and its key and checks that they belong together.
func load(dir, certFile, keyFile string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, err := os.ReadFile(filepath.Join(dir, certFile))
	if err != nil {
		return nil, nil, err
	}
	kb, err := os.ReadFile(filepath.Join(dir, keyFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fmt.Errorf("%s exists without its key %s", certFile, keyFile)
		}
		return nil, nil, err
	}
	cblk, _ := pem.Decode(cb)
	kblk, _ := pem.Decode(kb)
	if cblk == nil || kblk == nil {
		return nil, nil, fmt.Errorf("%s or %s is not PEM", certFile, keyFile)
	}
	cert, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", certFile, err)
	}
	k, err := x509.ParsePKCS8PrivateKey(kblk.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", keyFile, err)
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("%s is not an ECDSA key", keyFile)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, nil, fmt.Errorf("%s does not belong to %s", keyFile, certFile)
	}
	return cert, key, nil
}

func writeFile(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}
