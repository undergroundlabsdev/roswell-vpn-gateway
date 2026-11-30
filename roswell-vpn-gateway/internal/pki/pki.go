// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package pki is the certificate toolkit (SPEC §6.5): keys, signing CAs,
// issuing, CSRs, CRLs, parsing (PEM, DER, PKCS#7, PKCS#12) and inspection.
// It uses only the Go standard library plus go-pkcs12, and does no file I/O.
package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/mail"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// KeyType names a key algorithm and size.
type KeyType string

const (
	RSA2048   KeyType = "rsa2048"
	RSA3072   KeyType = "rsa3072"
	RSA4096   KeyType = "rsa4096"
	ECDSAP256 KeyType = "ecdsa-p256"
	ECDSAP384 KeyType = "ecdsa-p384"
	Ed25519   KeyType = "ed25519"
)

// KeyTypes lists the supported key types, default first.
var KeyTypes = []KeyType{ECDSAP256, ECDSAP384, RSA2048, RSA3072, RSA4096, Ed25519}

// Label is a human name for a key type.
func (k KeyType) Label() string {
	switch k {
	case RSA2048:
		return "RSA 2048"
	case RSA3072:
		return "RSA 3072"
	case RSA4096:
		return "RSA 4096"
	case ECDSAP256:
		return "ECDSA P-256"
	case ECDSAP384:
		return "ECDSA P-384"
	case Ed25519:
		return "Ed25519"
	}
	return string(k)
}

// GenerateKey creates a private key.
func GenerateKey(k KeyType) (crypto.Signer, error) {
	switch k {
	case RSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case RSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case RSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case ECDSAP256, "":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case ECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case Ed25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	}
	return nil, fmt.Errorf("unknown key type %q", k)
}

// KeyPEM encodes a private key as PKCS#8 PEM.
func KeyPEM(k crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseKey reads a private key (PKCS#8, PKCS#1 or SEC 1; PEM or DER).
func ParseKey(data []byte) (crypto.Signer, error) {
	der := data
	if b := firstPEM(data, "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"); b != nil {
		if x509.IsEncryptedPEMBlock(b) { //nolint:staticcheck // detecting legacy encryption only
			return nil, errors.New("encrypted private keys are not supported; remove the passphrase first")
		}
		der = b.Bytes
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	return nil, errors.New("no usable private key found (PKCS#8, PKCS#1 or EC, PEM or DER)")
}

func firstPEM(data []byte, types ...string) *pem.Block {
	rest := data
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil
		}
		for _, t := range types {
			if b.Type == t {
				return b
			}
		}
	}
}

// CertPEM encodes certificates as PEM.
func CertPEM(certs ...*x509.Certificate) []byte {
	var b bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return b.Bytes()
}

// ParseCerts reads certificates from PEM (any number), DER, or PKCS#7
// (PEM or DER), the formats CAs hand out.
func ParseCerts(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := data
	found := false
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		found = true
		switch b.Type {
		case "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		case "PKCS7", "CMS":
			cs, err := parsePKCS7(b.Bytes)
			if err != nil {
				return nil, err
			}
			out = append(out, cs...)
		}
	}
	if found {
		if len(out) == 0 {
			return nil, errors.New("no certificates in the PEM data")
		}
		return out, nil
	}
	if cs, err := x509.ParseCertificates(data); err == nil && len(cs) > 0 {
		return cs, nil
	}
	if cs, err := parsePKCS7(data); err == nil {
		return cs, nil
	}
	return nil, errors.New("no certificates found (PEM, DER or PKCS#7)")
}

// PKCS#7 / CMS SignedData, certificates only (RFC 2315 §9.1).
type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      asn1.RawValue
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      asn1.RawValue
}

var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

func parsePKCS7(der []byte) ([]*x509.Certificate, error) {
	var ci contentInfo
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil, fmt.Errorf("PKCS#7: %w", err)
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, errors.New("PKCS#7: not SignedData")
	}
	var sd signedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("PKCS#7 SignedData: %w", err)
	}
	if len(sd.Certificates.Bytes) == 0 {
		return nil, errors.New("PKCS#7: no certificates")
	}
	return x509.ParseCertificates(sd.Certificates.Bytes)
}

// Subject is a certificate subject.
type Subject struct {
	CN, O, OU, C, ST, L string
}

// Name converts to pkix.Name.
func (s Subject) Name() pkix.Name {
	n := pkix.Name{CommonName: s.CN}
	add := func(dst *[]string, v string) {
		if v != "" {
			*dst = append(*dst, v)
		}
	}
	add(&n.Organization, s.O)
	add(&n.OrganizationalUnit, s.OU)
	add(&n.Country, s.C)
	add(&n.Province, s.ST)
	add(&n.Locality, s.L)
	return n
}

// CAOptions describe a signing CA.
type CAOptions struct {
	Subject  Subject
	KeyType  KeyType
	Validity time.Duration
	PathLen  int // -1 = unlimited
	CRLURLs  []string
	AIAURLs  []string // issuing-certificate URLs
}

// Usage selects extended key usages for an issued certificate.
type Usage struct {
	ServerAuth      bool
	ClientAuth      bool
	IKEIntermediate bool // 1.3.6.1.5.5.8.2.2, wanted by some IKE peers
}

// IssueOptions describe an end-entity certificate.
type IssueOptions struct {
	Subject  Subject
	SANs     []string // IPs, DNS names and email addresses, auto-detected
	KeyType  KeyType
	Validity time.Duration
	Usage    Usage
	CRLURLs  []string
	AIAURLs  []string
}

var oidIKEIntermediate = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 8, 2, 2}

func randomSerial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n.Add(n, big.NewInt(1))
}

func caTemplate(o CAOptions, serial *big.Int, now time.Time) *x509.Certificate {
	t := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               o.Subject.Name(),
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(o.Validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		CRLDistributionPoints: o.CRLURLs,
		IssuingCertificateURL: o.AIAURLs,
	}
	if o.PathLen >= 0 {
		t.MaxPathLen = o.PathLen
		t.MaxPathLenZero = o.PathLen == 0
	} else {
		t.MaxPathLen = -1
	}
	return t
}

// NewRootCA creates a self-signed CA.
func NewRootCA(o CAOptions, now time.Time) (*x509.Certificate, crypto.Signer, error) {
	key, err := GenerateKey(o.KeyType)
	if err != nil {
		return nil, nil, err
	}
	tmpl := caTemplate(o, randomSerial(), now)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	c, err := x509.ParseCertificate(der)
	return c, key, err
}

// NewIntermediateCA creates a CA signed by parent.
func NewIntermediateCA(parent *x509.Certificate, parentKey crypto.Signer, o CAOptions, serial *big.Int, now time.Time) (*x509.Certificate, crypto.Signer, error) {
	key, err := GenerateKey(o.KeyType)
	if err != nil {
		return nil, nil, err
	}
	c, err := sign(caTemplate(o, serial, now), parent, parentKey, key.Public(), now)
	return c, key, err
}

func sign(tmpl, parent *x509.Certificate, parentKey crypto.Signer, pub crypto.PublicKey, now time.Time) (*x509.Certificate, error) {
	if !parent.IsCA {
		return nil, errors.New("the issuer is not a CA")
	}
	if now.After(parent.NotAfter) {
		return nil, errors.New("the issuing CA has expired")
	}
	if tmpl.NotAfter.After(parent.NotAfter) {
		tmpl.NotAfter = parent.NotAfter // never outlive the issuer
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func eeTemplate(o IssueOptions, serial *big.Int, now time.Time, pub crypto.PublicKey) (*x509.Certificate, error) {
	t := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               o.Subject.Name(),
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(o.Validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		CRLDistributionPoints: o.CRLURLs,
		IssuingCertificateURL: o.AIAURLs,
	}
	if _, ok := pub.(*rsa.PublicKey); ok {
		t.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	if o.Usage.ServerAuth {
		t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	}
	if o.Usage.ClientAuth {
		t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	if o.Usage.IKEIntermediate {
		t.UnknownExtKeyUsage = append(t.UnknownExtKeyUsage, oidIKEIntermediate)
	}
	if err := addSANs(t, o.SANs); err != nil {
		return nil, err
	}
	return t, nil
}

// addSANs sorts entries into IP, email and DNS subject alternative names.
func addSANs(t *x509.Certificate, sans []string) error {
	for _, s := range sans {
		s = strings.TrimSpace(s)
		switch {
		case s == "":
		case net.ParseIP(s) != nil:
			t.IPAddresses = append(t.IPAddresses, net.ParseIP(s))
		case strings.Contains(s, "@"):
			if _, err := mail.ParseAddress(s); err != nil {
				return fmt.Errorf("%q is not an email address", s)
			}
			t.EmailAddresses = append(t.EmailAddresses, s)
		default:
			t.DNSNames = append(t.DNSNames, s)
		}
	}
	return nil
}

// Issue creates a key and a certificate signed by ca.
func Issue(ca *x509.Certificate, caKey crypto.Signer, o IssueOptions, serial *big.Int, now time.Time) (*x509.Certificate, crypto.Signer, error) {
	key, err := GenerateKey(o.KeyType)
	if err != nil {
		return nil, nil, err
	}
	tmpl, err := eeTemplate(o, serial, now, key.Public())
	if err != nil {
		return nil, nil, err
	}
	c, err := sign(tmpl, ca, caKey, key.Public(), now)
	return c, key, err
}

// CreateCSR makes a certificate request for key.
func CreateCSR(key crypto.Signer, subject Subject, sans []string) ([]byte, error) {
	var t x509.Certificate
	if err := addSANs(&t, sans); err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: subject.Name(), DNSNames: t.DNSNames, IPAddresses: t.IPAddresses, EmailAddresses: t.EmailAddresses,
	}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// ParseCSR reads a PEM or DER certificate request and checks its signature.
func ParseCSR(data []byte) (*x509.CertificateRequest, error) {
	der := data
	if b := firstPEM(data, "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"); b != nil {
		der = b.Bytes
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	return csr, csr.CheckSignature()
}

// SignCSR issues a certificate for a request (subject and SANs from the
// request unless o overrides them).
func SignCSR(ca *x509.Certificate, caKey crypto.Signer, csr *x509.CertificateRequest, o IssueOptions, serial *big.Int, now time.Time) (*x509.Certificate, error) {
	if o.Subject == (Subject{}) {
		o.Subject = SubjectOf(csr.Subject)
	}
	tmpl, err := eeTemplate(o, serial, now, csr.PublicKey)
	if err != nil {
		return nil, err
	}
	if len(o.SANs) == 0 {
		tmpl.DNSNames, tmpl.IPAddresses, tmpl.EmailAddresses = csr.DNSNames, csr.IPAddresses, csr.EmailAddresses
	}
	return sign(tmpl, ca, caKey, csr.PublicKey, now)
}

// SubjectOf converts back from pkix.Name.
func SubjectOf(n pkix.Name) Subject {
	first := func(l []string) string {
		if len(l) > 0 {
			return l[0]
		}
		return ""
	}
	return Subject{CN: n.CommonName, O: first(n.Organization), OU: first(n.OrganizationalUnit),
		C: first(n.Country), ST: first(n.Province), L: first(n.Locality)}
}

// Revoked is one entry of a CRL.
type Revoked struct {
	Serial *big.Int
	At     time.Time
	Reason int // RFC 5280 CRLReason
}

// CRL signs a revocation list valid until next.
func CRL(ca *x509.Certificate, caKey crypto.Signer, revoked []Revoked, number int64, now, next time.Time) ([]byte, error) {
	var entries []x509.RevocationListEntry
	for _, r := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: r.Serial, RevocationTime: r.At, ReasonCode: r.Reason})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		RevokedCertificateEntries: entries, Number: big.NewInt(number), ThisUpdate: now, NextUpdate: next,
	}, ca, caKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), nil
}

// ParseCRL reads a PEM or DER CRL.
func ParseCRL(data []byte) (*x509.RevocationList, error) {
	der := data
	if b := firstPEM(data, "X509 CRL"); b != nil {
		der = b.Bytes
	}
	return x509.ParseRevocationList(der)
}

// KeyMatches reports whether key is the private key of cert.
func KeyMatches(cert *x509.Certificate, key crypto.Signer) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	pub, ok := key.Public().(equaler)
	return ok && pub.Equal(cert.PublicKey)
}

// Verify checks cert chains to one of roots via intermediates at time now.
func Verify(cert *x509.Certificate, intermediates, roots []*x509.Certificate, now time.Time) error {
	r, i := x509.NewCertPool(), x509.NewCertPool()
	for _, c := range roots {
		r.AddCert(c)
	}
	for _, c := range intermediates {
		i.AddCert(c)
	}
	_, err := cert.Verify(x509.VerifyOptions{Roots: r, Intermediates: i, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err
}

// ParsePKCS12 reads a PKCS#12 bundle: key, certificate and CA chain.
func ParsePKCS12(data []byte, password string) (crypto.Signer, *x509.Certificate, []*x509.Certificate, error) {
	k, c, chain, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("PKCS#12: %w (wrong passphrase?)", err)
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, nil, nil, errors.New("PKCS#12: unsupported key type")
	}
	return s, c, chain, nil
}

// EncodePKCS12 builds a PKCS#12 bundle (AES-256, PBKDF2) for export.
func EncodePKCS12(key crypto.Signer, cert *x509.Certificate, chain []*x509.Certificate, password string) ([]byte, error) {
	return pkcs12.Modern.Encode(key, cert, chain, password)
}

// Info is what the UI shows about a certificate.
type Info struct {
	Subject     string
	Issuer      string
	Serial      string
	NotBefore   time.Time
	NotAfter    time.Time
	KeyType     string
	Fingerprint string // SHA-256, colon separated
	IsCA        bool
	PathLen     string
	SANs        []string
	SelfSigned  bool
}

// Describe summarises a certificate.
func Describe(c *x509.Certificate) Info {
	sum := sha256.Sum256(c.Raw)
	var fp []string
	for _, b := range sum {
		fp = append(fp, fmt.Sprintf("%02X", b))
	}
	i := Info{
		Subject: DN(c.RawSubject), Issuer: DN(c.RawIssuer), Serial: fmt.Sprintf("%X", c.SerialNumber),
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, KeyType: PublicKeyType(c.PublicKey),
		Fingerprint: strings.Join(fp, ":"), IsCA: c.IsCA, SelfSigned: bytes.Equal(c.RawIssuer, c.RawSubject),
	}
	if c.IsCA {
		switch {
		case c.MaxPathLen > 0 || c.MaxPathLenZero:
			i.PathLen = fmt.Sprint(c.MaxPathLen)
		default:
			i.PathLen = "unlimited"
		}
	}
	i.SANs = SANs(c)
	return i
}

// SANs lists a certificate's subject alternative names.
func SANs(c *x509.Certificate) []string {
	var out []string
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	out = append(out, c.DNSNames...)
	out = append(out, c.EmailAddresses...)
	return out
}

// PublicKeyType names a public key.
func PublicKeyType(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "unknown"
}

// HasIdentity reports whether an IKE identity is in the certificate: its
// subject DN, or one of its SANs. strongSwan accepts an ID only if it does.
func HasIdentity(c *x509.Certificate, id string) bool {
	if id == "" || SameDN(DN(c.RawSubject), id) {
		return true
	}
	for _, s := range SANs(c) {
		if strings.EqualFold(s, id) {
			return true
		}
	}
	if ip := net.ParseIP(id); ip != nil {
		for _, a := range c.IPAddresses {
			if a.Equal(ip) {
				return true
			}
		}
	}
	return false
}

// ---- Distinguished Names, the way strongSwan writes and compares them ----------

var dnNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street",
	"2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.4": "SN", "2.5.4.5": "serialNumber",
	"2.5.4.12": "T", "2.5.4.17": "postalCode", "2.5.4.41": "N", "2.5.4.42": "G", "2.5.4.43": "I",
	"2.5.4.46": "dnQualifier", "1.2.840.113549.1.9.1": "E",
	"0.9.2342.19200300.100.1.1": "UID", "0.9.2342.19200300.100.1.25": "DC",
}

// Other spellings strongSwan accepts in a DN string.
var dnAliases = map[string]string{"EMAILADDRESS": "E", "EMAIL": "E", "SERIALNUMBER": "serialNumber",
	"STREET": "street", "POSTALCODE": "postalCode", "DNQUALIFIER": "dnQualifier", "S": "ST"}

// DN formats a DER-encoded name in certificate order, as strongSwan does
// ("C=US, O=Lab, CN=gw1"): the form a DN identity must take to match.
func DN(raw []byte) string {
	var seq pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &seq); err != nil {
		return ""
	}
	var parts []string
	for _, rdn := range seq {
		for _, atv := range rdn {
			k, ok := dnNames[atv.Type.String()]
			if !ok {
				k = atv.Type.String()
			}
			parts = append(parts, k+"="+fmt.Sprint(atv.Value))
		}
	}
	return strings.Join(parts, ", ")
}

type dnPart struct{ k, v string }

// ParseDN splits "C=US, O=Lab, CN=gw1" (or "/C=US/O=Lab/CN=gw1") into
// attribute/value pairs. ok is false when it is not a DN.
func ParseDN(s string) (parts []dnPart, ok bool) {
	s = strings.TrimSpace(s)
	sep := ','
	if strings.HasPrefix(s, "/") {
		sep, s = '/', s[1:]
	}
	var cur strings.Builder
	var fields []string
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
		case rune(s[i]) == sep:
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(s[i])
		}
	}
	fields = append(fields, cur.String())
	for _, f := range fields {
		k, v, found := strings.Cut(f, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !found || k == "" {
			return nil, false
		}
		if a, ok := dnAliases[strings.ToUpper(k)]; ok {
			k = a
		}
		parts = append(parts, dnPart{strings.ToUpper(k), v})
	}
	return parts, len(parts) > 0
}

// SameDN compares two DN strings attribute by attribute, in order and
// ignoring case and spacing, as strongSwan matches a DN identity.
func SameDN(a, b string) bool {
	x, ok1 := ParseDN(a)
	y, ok2 := ParseDN(b)
	if !ok1 || !ok2 || len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i].k != y[i].k || !strings.EqualFold(x[i].v, y[i].v) {
			return false
		}
	}
	return true
}
