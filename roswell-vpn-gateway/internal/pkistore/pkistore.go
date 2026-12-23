// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package pkistore keeps the PKI on disk in the SPEC §8 layout and performs
// PKI actions immediately (user decision, DECISIONS D25):
//
//	/etc/swanctl-tui/ca/<ca>/{ca.pem,ca.key,serial,index.json,crl.pem}  signing CAs (0700)
//	/etc/swanctl-tui/csr/<name>.csr                                      pending requests
//	/etc/swanctl/x509/<cert>.pem       certificates (ours and peers')
//	/etc/swanctl/private/<cert>.pem    their private keys (0600)
//	/etc/swanctl/x509ca/<ca>.pem       trusted CAs (imported, or our CAs marked trusted)
//	/etc/swanctl/x509crl/<ca>.crl      CRLs
//
// Files it writes start with the MANAGED header (strongSwan ignores text
// before a PEM block); files without it are listed as external and never
// changed or deleted. Each action returns the Effects charon needs.
package pkistore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/model"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/safefile"
)

// Store locates the PKI.
type Store struct {
	SwanctlDir string // /etc/swanctl
	ToolDir    string // /etc/swanctl-tui
	Now        func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

func (s *Store) x509() string          { return filepath.Join(s.SwanctlDir, "x509") }
func (s *Store) x509ca() string        { return filepath.Join(s.SwanctlDir, "x509ca") }
func (s *Store) x509crl() string       { return filepath.Join(s.SwanctlDir, "x509crl") }
func (s *Store) private() string       { return filepath.Join(s.SwanctlDir, "private") }
func (s *Store) caRoot() string        { return filepath.Join(s.ToolDir, "ca") }
func (s *Store) csrDir() string        { return filepath.Join(s.ToolDir, "csr") }
func (s *Store) caDir(n string) string { return filepath.Join(s.caRoot(), n) }

// CSRPath / CACSRPath are where a pending request is kept until its signed
// certificate is imported.
func (s *Store) CSRPath(name string) string   { return filepath.Join(s.csrDir(), name+".csr") }
func (s *Store) CACSRPath(name string) string { return filepath.Join(s.caDir(name), "ca.csr") }

// KeyPath is where the private key of one of our certificates is kept.
func (s *Store) KeyPath(name string) string { return filepath.Join(s.private(), name+".pem") }

// CertPath / AnchorPath are where strongSwan finds a certificate / CA.
func (s *Store) CertPath(name string) string   { return filepath.Join(s.x509(), name+".pem") }
func (s *Store) AnchorPath(name string) string { return filepath.Join(s.x509ca(), name+".pem") }

// ---- what is on disk --------------------------------------------------------------

// Cert is a certificate object (x509/<name>.pem).
type Cert struct {
	Name     string
	Cert     *x509.Certificate // nil while a CSR is pending
	Info     pki.Info
	HasKey   bool
	Managed  bool
	Pending  bool   // CSR generated, signed certificate not imported yet
	CSR      []byte // pending request (PEM)
	IssuedBy string // our CA that issued it, if any
}

// CA is one of our signing CAs.
type CA struct {
	Name    string
	Cert    *x509.Certificate // nil while its CSR is pending
	Info    pki.Info
	Kind    string // Root, Intermediate, CSR pending
	Trusted bool   // copy in x509ca: peers it issued are accepted
	Index   Index
	CSR     []byte
	Chain   []*x509.Certificate // issuers above it (intermediates)
	// CRL is its revocation list as the IKE daemons are given it; nil
	// when it has none that can be read.
	CRL *x509.RevocationList
}

// Anchor is a trusted CA certificate in x509ca.
type Anchor struct {
	Name    string
	Cert    *x509.Certificate
	Info    pki.Info
	Managed bool
	OurCA   bool // the trusted copy of one of our CAs
	CRL     *x509.RevocationList
}

// Index is a CA's registry of issued certificates (index.json).
type Index struct {
	NextSerial string   `json:"next_serial"` // hex
	CRLNumber  int64    `json:"crl_number"`
	CRLURLs    []string `json:"crl_urls,omitempty"` // put into issued certificates
	AIAURLs    []string `json:"aia_urls,omitempty"`
	Issued     []Issued `json:"issued"`
}

// Issued is one certificate a CA signed.
type Issued struct {
	Serial    string    `json:"serial"`
	Name      string    `json:"name"`
	Subject   string    `json:"subject"`
	NotAfter  time.Time `json:"not_after"`
	Revoked   bool      `json:"revoked,omitempty"`
	RevokedAt time.Time `json:"revoked_at,omitempty"`
	Reason    int       `json:"reason,omitempty"`
	// Signed: from a peer's request (D323); its key is the peer's, and
	// the certificate is kept as issued/<serial>.pem in the CA's directory.
	Signed bool `json:"signed,omitempty"`
}

// Snapshot is the whole PKI.
type Snapshot struct {
	Certs   []Cert
	CAs     []CA
	Anchors []Anchor
	Errors  []string // files that could not be read
}

// Cert / CA / Anchor look objects up by name.
func (sn *Snapshot) Cert(name string) *Cert {
	for i := range sn.Certs {
		if sn.Certs[i].Name == name {
			return &sn.Certs[i]
		}
	}
	return nil
}

func (sn *Snapshot) CA(name string) *CA {
	for i := range sn.CAs {
		if sn.CAs[i].Name == name {
			return &sn.CAs[i]
		}
	}
	return nil
}

func (sn *Snapshot) Anchor(name string) *Anchor {
	for i := range sn.Anchors {
		if sn.Anchors[i].Name == name {
			return &sn.Anchors[i]
		}
	}
	return nil
}

// Below reports whether a CA certificate is top, has top's key, or was
// issued by one that is, through the CAs known here: what it signs is then
// accepted where top is trusted.
func (sn *Snapshot) Below(ca, top *x509.Certificate) bool {
	known := []*x509.Certificate{top}
	for _, c := range sn.CAs {
		if c.Cert != nil {
			known = append(known, c.Cert)
		}
		known = append(known, c.Chain...)
	}
	for _, a := range sn.Anchors {
		known = append(known, a.Cert)
	}
	seen := map[*x509.Certificate]bool{}
	var below func(c *x509.Certificate) bool
	below = func(c *x509.Certificate) bool {
		if bytes.Equal(c.RawSubjectPublicKeyInfo, top.RawSubjectPublicKeyInfo) {
			return true
		}
		for _, up := range known {
			if !seen[up] && c.CheckSignatureFrom(up) == nil {
				seen[up] = true
				if below(up) {
					return true
				}
			}
		}
		return false
	}
	return below(ca)
}

func managed(data []byte) bool { return strings.HasPrefix(string(data), model.ManagedHeader) }

func pemFiles(dir, ext string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ext) {
			out = append(out, strings.TrimSuffix(e.Name(), ext))
		}
	}
	sort.Strings(out)
	return out
}

// Load reads the PKI from disk.
func (s *Store) Load() (*Snapshot, error) {
	sn := &Snapshot{}
	bad := func(path string, err error) { sn.Errors = append(sn.Errors, fmt.Sprintf("%s: %v", path, err)) }

	// Our CAs.
	entries, _ := os.ReadDir(s.caRoot())
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		ca, err := s.loadCA(e.Name())
		if err != nil {
			bad(s.caDir(e.Name()), err)
			continue
		}
		sn.CAs = append(sn.CAs, *ca)
	}
	ours := map[string]*CA{}
	for i := range sn.CAs {
		ours[sn.CAs[i].Name] = &sn.CAs[i]
	}

	// Trusted CAs.
	for _, n := range pemFiles(s.x509ca(), ".pem") {
		data, err := os.ReadFile(s.AnchorPath(n))
		if err != nil {
			bad(s.AnchorPath(n), err)
			continue
		}
		certs, err := pki.ParseCerts(data)
		if err != nil {
			bad(s.AnchorPath(n), err)
			continue
		}
		a := Anchor{Name: n, Cert: certs[0], Info: pki.Describe(certs[0]), Managed: managed(data)}
		if ca := ours[n]; ca != nil && ca.Cert != nil && ca.Cert.Equal(certs[0]) {
			a.OurCA = true
			ca.Trusted = true
		}
		if crl, err := os.ReadFile(filepath.Join(s.x509crl(), n+".crl")); err == nil {
			if c, err := pki.ParseCRL(crl); err == nil {
				a.CRL = c
			}
		}
		sn.Anchors = append(sn.Anchors, a)
	}

	// Certificates, keys and pending requests.
	keys := map[string]bool{}
	for _, n := range pemFiles(s.private(), ".pem") {
		keys[n] = true
	}
	for _, n := range pemFiles(s.x509(), ".pem") {
		data, err := os.ReadFile(s.CertPath(n))
		if err != nil {
			bad(s.CertPath(n), err)
			continue
		}
		certs, err := pki.ParseCerts(data)
		if err != nil {
			bad(s.CertPath(n), err)
			continue
		}
		c := Cert{Name: n, Cert: certs[0], Info: pki.Describe(certs[0]), HasKey: keys[n], Managed: managed(data)}
		for _, ca := range sn.CAs {
			if ca.Cert != nil && certs[0].CheckSignatureFrom(ca.Cert) == nil {
				c.IssuedBy = ca.Name
			}
		}
		sn.Certs = append(sn.Certs, c)
	}
	for _, n := range pemFiles(s.csrDir(), ".csr") {
		if sn.Cert(n) != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.csrDir(), n+".csr"))
		if err != nil {
			bad(n, err)
			continue
		}
		c := Cert{Name: n, Pending: true, CSR: data, HasKey: keys[n], Managed: true}
		if req, err := pki.ParseCSR(data); err == nil {
			c.Info.Subject = pki.DN(req.RawSubject)
		}
		sn.Certs = append(sn.Certs, c)
	}
	return sn, nil
}

func (s *Store) loadCA(name string) (*CA, error) {
	// Every way to a CA comes here: a name that is a path is no CA (D293).
	if !safeName(name) {
		return nil, fmt.Errorf("%q is not the name of a CA", name)
	}
	dir := s.caDir(name)
	ca := &CA{Name: name}
	idx, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err == nil {
		if err := json.Unmarshal(idx, &ca.Index); err != nil {
			return nil, fmt.Errorf("index.json: %w", err)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if errors.Is(err, os.ErrNotExist) {
		if csr, err := os.ReadFile(filepath.Join(dir, "ca.csr")); err == nil {
			ca.Kind, ca.CSR = "CSR pending", csr
			if req, err := pki.ParseCSR(csr); err == nil {
				ca.Info.Subject = pki.DN(req.RawSubject)
			}
			return ca, nil
		}
		return nil, errors.New("no ca.pem")
	}
	if err != nil {
		return nil, err
	}
	certs, err := pki.ParseCerts(data)
	if err != nil {
		return nil, err
	}
	ca.Cert, ca.Info = certs[0], pki.Describe(certs[0])
	ca.Kind = "Intermediate"
	if ca.Info.SelfSigned {
		ca.Kind = "Root"
	}
	if chain, err := os.ReadFile(filepath.Join(dir, "chain.pem")); err == nil {
		ca.Chain, _ = pki.ParseCerts(chain)
	}
	// The copy the IKE daemons are fed from; the CA's own if that is gone.
	for _, p := range []string{filepath.Join(s.x509crl(), name+".crl"), filepath.Join(dir, "crl.pem")} {
		if data, err := os.ReadFile(p); err == nil {
			if crl, err := pki.ParseCRL(data); err == nil {
				ca.CRL = crl
				break
			}
		}
	}
	return ca, nil
}

// safeName reports whether a name can be part of a path in the store:
// letters, digits, dot, dash and underscore, beginning with a letter or a
// digit.
func safeName(n string) bool {
	if n == "" || len(n) > 63 {
		return false
	}
	for i, r := range n {
		alnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !alnum && (i == 0 || !strings.ContainsRune("._-", r)) {
			return false
		}
	}
	return true
}

func (s *Store) caKey(name string) (*x509.Certificate, crypto.Signer, *Index, error) {
	ca, err := s.loadCA(name)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("CA %s: %w", name, err)
	}
	if ca.Cert == nil {
		return nil, nil, nil, fmt.Errorf("CA %s is waiting for its signed certificate", name)
	}
	data, err := os.ReadFile(filepath.Join(s.caDir(name), "ca.key"))
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := pki.ParseKey(data)
	if err != nil {
		return nil, nil, nil, err
	}
	return ca.Cert, key, &ca.Index, nil
}

// ---- writing ---------------------------------------------------------------------------

// Effect is what charon must do after an action.
type Effect struct {
	Kind string // "ca", "cert", "key", "crl", or "reload" (something was removed)
	Data []byte
}

func header(data []byte) []byte { return append([]byte(model.ManagedHeader+"\n"), data...) }

// put writes a managed file; it refuses to replace a file it does not manage.
func put(path string, data []byte, mode os.FileMode) error {
	if old, err := os.ReadFile(path); err == nil && !managed(old) {
		return fmt.Errorf("%s exists and the gateway did not write it. The gateway never overwrites such a file", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), dirMode(path)); err != nil {
		return err
	}
	return safefile.Write(path, header(data), mode)
}

func dirMode(path string) os.FileMode {
	if strings.Contains(path, "/private") || strings.Contains(path, "swanctl-tui") {
		return 0o700
	}
	return 0o755
}

func remove(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !managed(data) {
		return fmt.Errorf("the gateway did not write %s. The gateway never deletes such a file", path)
	}
	return os.Remove(path)
}

// CheckName is the rule for the name of a new certificate or CA, and what
// is said when a name does not keep it.
func CheckName(name string) error {
	switch {
	case name == "":
		return errors.New("a name is necessary")
	case !reNewName.MatchString(name):
		return fmt.Errorf("the name %q is not valid. A name starts with a letter, contains only letters, digits, - and _, and has a maximum of 32 characters", name)
	}
	return nil
}

var reNewName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)

// SafeName reports whether a name can be that of something in the store,
// and not a path: those of an imported chain are longer than CheckName
// allows, and earlier releases may have allowed others.
func SafeName(name string) bool { return reSafeName.MatchString(name) }

var reSafeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

func (s *Store) free(names ...string) error {
	sn, _ := s.Load()
	for _, n := range names {
		if err := CheckName(n); err != nil {
			return err
		}
		if sn.Cert(n) != nil || sn.CA(n) != nil || sn.Anchor(n) != nil {
			return fmt.Errorf("a certificate or CA named %q already exists", n)
		}
	}
	return nil
}

func (s *Store) saveIndex(name string, idx *Index) error {
	data, _ := json.MarshalIndent(idx, "", "  ")
	if err := safefile.Write(filepath.Join(s.caDir(name), "index.json"), data, 0o600); err != nil {
		return err
	}
	return safefile.Write(filepath.Join(s.caDir(name), "serial"), []byte(idx.NextSerial+"\n"), 0o600)
}

func (idx *Index) take() *big.Int {
	n, ok := new(big.Int).SetString(idx.NextSerial, 16)
	if !ok || n.Sign() <= 0 {
		n = big.NewInt(2) // 1 is never used: roots get a random serial
	}
	idx.NextSerial = fmt.Sprintf("%X", new(big.Int).Add(n, big.NewInt(1)))
	return n
}

func (s *Store) writeCA(name string, cert *x509.Certificate, key crypto.Signer, chain []*x509.Certificate, idx *Index, trusted bool) ([]Effect, error) {
	dir := s.caDir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)
	if key != nil {
		k, err := pki.KeyPEM(key)
		if err != nil {
			return nil, err
		}
		if err := safefile.Write(filepath.Join(dir, "ca.key"), k, 0o600); err != nil {
			return nil, err
		}
	}
	if err := safefile.Write(filepath.Join(dir, "ca.pem"), pki.CertPEM(cert), 0o600); err != nil {
		return nil, err
	}
	if len(chain) > 0 {
		if err := safefile.Write(filepath.Join(dir, "chain.pem"), pki.CertPEM(chain...), 0o600); err != nil {
			return nil, err
		}
	}
	if idx.NextSerial == "" {
		idx.NextSerial = "2"
	}
	if err := s.saveIndex(name, idx); err != nil {
		return nil, err
	}
	eff := []Effect{}
	if trusted {
		e, err := s.SetTrusted(name, true)
		if err != nil {
			return nil, err
		}
		eff = append(eff, e...)
	}
	crl, err := s.GenerateCRL(name)
	return append(eff, crl...), err
}

// ---- CAs ---------------------------------------------------------------------------------

// CreateRootCA makes a self-signed signing CA.
func (s *Store) CreateRootCA(name string, o pki.CAOptions, trusted bool) ([]Effect, error) {
	if err := s.free(name); err != nil {
		return nil, err
	}
	cert, key, err := pki.NewRootCA(o, s.now())
	if err != nil {
		return nil, err
	}
	return s.writeCA(name, cert, key, nil, &Index{CRLURLs: o.CRLURLs, AIAURLs: o.AIAURLs}, trusted)
}

// CreateIntermediateCA makes a CA signed by one of our CAs.
func (s *Store) CreateIntermediateCA(name, parent string, o pki.CAOptions, trusted bool) ([]Effect, error) {
	if err := s.free(name); err != nil {
		return nil, err
	}
	pc, pk, idx, err := s.caKey(parent)
	if err != nil {
		return nil, err
	}
	serial := idx.take()
	cert, key, err := pki.NewIntermediateCA(pc, pk, o, serial, s.now())
	if err != nil {
		return nil, err
	}
	idx.Issued = append(idx.Issued, Issued{Serial: fmt.Sprintf("%X", serial), Name: name, Subject: cert.Subject.String(), NotAfter: cert.NotAfter})
	if err := s.saveIndex(parent, idx); err != nil {
		return nil, err
	}
	pca, _ := s.loadCA(parent)
	chain := append([]*x509.Certificate{pc}, pca.Chain...)
	return s.writeCA(name, cert, key, chain, &Index{CRLURLs: o.CRLURLs, AIAURLs: o.AIAURLs}, trusted)
}

// CreateCACSR starts an intermediate CA signed by an outside CA: key and
// request now, the signed certificate later (ImportCACert).
func (s *Store) CreateCACSR(name string, o pki.CAOptions) ([]byte, error) {
	if err := s.free(name); err != nil {
		return nil, err
	}
	key, err := pki.GenerateKey(o.KeyType)
	if err != nil {
		return nil, err
	}
	csr, err := pki.CreateCSR(key, o.Subject, nil)
	if err != nil {
		return nil, err
	}
	dir := s.caDir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	k, _ := pki.KeyPEM(key)
	if err := safefile.Write(filepath.Join(dir, "ca.key"), k, 0o600); err != nil {
		return nil, err
	}
	if err := safefile.Write(filepath.Join(dir, "ca.csr"), csr, 0o600); err != nil {
		return nil, err
	}
	idx := &Index{NextSerial: "2", CRLURLs: o.CRLURLs, AIAURLs: o.AIAURLs}
	return csr, s.saveIndex(name, idx)
}

// ImportCACert completes a CA started with CreateCACSR. chain may follow the
// certificate in data (issuers).
func (s *Store) ImportCACert(name string, data []byte, trusted bool) ([]Effect, error) {
	ca, err := s.loadCA(name)
	if err != nil {
		return nil, err
	}
	if ca.Cert != nil {
		return nil, fmt.Errorf("CA %s already has its certificate", name)
	}
	certs, err := pki.ParseCerts(data)
	if err != nil {
		return nil, err
	}
	kd, err := os.ReadFile(filepath.Join(s.caDir(name), "ca.key"))
	if err != nil {
		return nil, err
	}
	key, err := pki.ParseKey(kd)
	if err != nil {
		return nil, err
	}
	if !pki.KeyMatches(certs[0], key) {
		return nil, errors.New("this certificate is not for the key of the CA")
	}
	if !certs[0].IsCA {
		return nil, errors.New("the certificate is not a CA certificate (basicConstraints CA:FALSE)")
	}
	eff, err := s.writeCA(name, certs[0], nil, certs[1:], &ca.Index, trusted)
	if err == nil {
		_ = os.Remove(filepath.Join(s.caDir(name), "ca.csr"))
	}
	return eff, err
}

// SetTrusted adds or removes the trusted copy of one of our CAs in x509ca.
func (s *Store) SetTrusted(name string, on bool) ([]Effect, error) {
	ca, err := s.loadCA(name)
	if err != nil {
		return nil, err
	}
	if !on {
		return []Effect{{Kind: "reload"}}, remove(s.AnchorPath(name))
	}
	if ca.Cert == nil {
		return nil, fmt.Errorf("CA %s has no certificate yet", name)
	}
	if err := put(s.AnchorPath(name), pki.CertPEM(ca.Cert), 0o644); err != nil {
		return nil, err
	}
	return []Effect{{Kind: "ca", Data: ca.Cert.Raw}}, nil
}

// SetTrustedAs writes the trusted copy of one of our CAs under another
// name (test fixtures).
func (s *Store) SetTrustedAs(caName, as string) ([]Effect, error) {
	ca, err := s.loadCA(caName)
	if err != nil || ca.Cert == nil {
		return nil, fmt.Errorf("CA %s: %v", caName, err)
	}
	if err := put(s.AnchorPath(as), pki.CertPEM(ca.Cert), 0o644); err != nil {
		return nil, err
	}
	return []Effect{{Kind: "ca", Data: ca.Cert.Raw}}, nil
}

// CRLValidity is how long a CRL of one of our CAs is valid; one with less
// than CRLRenewBefore left is signed again by vgwd (D342), five days
// before the expiry warnings (30 days, D317) would show it.
const (
	CRLValidity    = 90 * 24 * time.Hour
	CRLRenewBefore = 35 * 24 * time.Hour
)

// CRLsDue lists our CAs whose CRL is to be signed again at now: it has
// less than before left, or there is none that can be read. A CA still
// waiting for its certificate, or whose certificate has expired, is left
// out.
func (sn *Snapshot) CRLsDue(now time.Time, before time.Duration) []string {
	var out []string
	for _, ca := range sn.CAs {
		if ca.Cert == nil || !now.Before(ca.Cert.NotAfter) {
			continue
		}
		if ca.CRL == nil || ca.CRL.NextUpdate.Before(now.Add(before)) {
			out = append(out, ca.Name)
		}
	}
	sort.Strings(out)
	return out
}

// GenerateCRL signs a fresh CRL for one of our CAs, valid CRLValidity: the
// certificates the index marks revoked, the next CRL number. It is how a
// CRL is first made, made after a revocation, and signed again before it
// expires (D342).
func (s *Store) GenerateCRL(name string) ([]Effect, error) {
	cert, key, idx, err := s.caKey(name)
	if err != nil {
		return nil, err
	}
	var rev []pki.Revoked
	for _, i := range idx.Issued {
		if i.Revoked {
			n, _ := new(big.Int).SetString(i.Serial, 16)
			rev = append(rev, pki.Revoked{Serial: n, At: i.RevokedAt, Reason: i.Reason})
		}
	}
	idx.CRLNumber++
	now := s.now()
	crl, err := pki.CRL(cert, key, rev, idx.CRLNumber, now, now.Add(CRLValidity))
	if err != nil {
		return nil, err
	}
	if err := s.saveIndex(name, idx); err != nil {
		return nil, err
	}
	if err := safefile.Write(filepath.Join(s.caDir(name), "crl.pem"), crl, 0o600); err != nil {
		return nil, err
	}
	if err := put(filepath.Join(s.x509crl(), name+".crl"), crl, 0o644); err != nil {
		return nil, err
	}
	return []Effect{{Kind: "crl", Data: crl}}, nil
}

// DeleteCA removes one of our CAs, its trusted copy and its CRL.
func (s *Store) DeleteCA(name string) ([]Effect, error) {
	if _, err := os.Stat(s.caDir(name)); err != nil {
		return nil, fmt.Errorf("there is no CA with the name %s", name)
	}
	for _, p := range []string{s.AnchorPath(name), filepath.Join(s.x509crl(), name+".crl")} {
		if err := remove(p); err != nil {
			return nil, err
		}
	}
	return []Effect{{Kind: "reload"}}, os.RemoveAll(s.caDir(name))
}

// ---- certificates -----------------------------------------------------------------------

func (s *Store) writeCert(name string, cert *x509.Certificate, key crypto.Signer) ([]Effect, error) {
	if err := put(s.CertPath(name), pki.CertPEM(cert), 0o644); err != nil {
		return nil, err
	}
	eff := []Effect{{Kind: "cert", Data: cert.Raw}}
	if key != nil {
		k, err := pki.KeyPEM(key)
		if err != nil {
			return nil, err
		}
		if err := put(filepath.Join(s.private(), name+".pem"), k, 0o600); err != nil {
			return nil, err
		}
		eff = append(eff, Effect{Kind: "key", Data: k})
	}
	return eff, nil
}

// Issue creates a key and a certificate signed by one of our CAs.
func (s *Store) Issue(name, caName string, o pki.IssueOptions) ([]Effect, error) {
	if err := s.free(name); err != nil {
		return nil, err
	}
	cc, ck, idx, err := s.caKey(caName)
	if err != nil {
		return nil, err
	}
	if len(o.CRLURLs) == 0 {
		o.CRLURLs = idx.CRLURLs
	}
	if len(o.AIAURLs) == 0 {
		o.AIAURLs = idx.AIAURLs
	}
	serial := idx.take()
	cert, key, err := pki.Issue(cc, ck, o, serial, s.now())
	if err != nil {
		return nil, fmt.Errorf("CA %s: %w", caName, err)
	}
	idx.Issued = append(idx.Issued, Issued{Serial: fmt.Sprintf("%X", serial), Name: name, Subject: cert.Subject.String(), NotAfter: cert.NotAfter})
	if err := s.saveIndex(caName, idx); err != nil {
		return nil, err
	}
	return s.writeCert(name, cert, key)
}

// SignRequest signs a peer's certificate request with one of our CAs
// (D323): a peer that is not a Roswell gateway (an ASA, a FortiGate, a
// Check Point) makes its key and the request, and gets the certificate
// back. The subject is the request's; the names too, unless o.SANs
// replaces them. The certificate is recorded under the CA by name, kept to
// be shown again, and can be revoked; it is not one of this gateway's.
func (s *Store) SignRequest(caName, name string, csrData []byte, o pki.IssueOptions) (*x509.Certificate, error) {
	if err := CheckName(name); err != nil {
		return nil, err
	}
	csr, err := pki.ParseCSR(csrData)
	if err != nil {
		return nil, fmt.Errorf("the file is not a certificate request, or its signature is not valid: %v", err)
	}
	if err := checkRequestKey(csr.PublicKey); err != nil {
		return nil, err
	}
	if len(o.SANs) == 0 && csr.Subject.CommonName == "" && len(csr.DNSNames)+len(csr.IPAddresses)+len(csr.EmailAddresses) == 0 {
		return nil, errors.New("the request names nothing. Give the names that the certificate must contain")
	}
	cc, ck, idx, err := s.caKey(caName)
	if err != nil {
		return nil, err
	}
	for _, i := range idx.Issued {
		if strings.EqualFold(i.Name, name) {
			return nil, fmt.Errorf("CA %s has a certificate named %s already", caName, i.Name)
		}
	}
	if len(o.CRLURLs) == 0 {
		o.CRLURLs = idx.CRLURLs
	}
	if len(o.AIAURLs) == 0 {
		o.AIAURLs = idx.AIAURLs
	}
	serial := idx.take()
	cert, err := pki.SignCSR(cc, ck, csr, o, serial, s.now())
	if err != nil {
		return nil, fmt.Errorf("CA %s: %w", caName, err)
	}
	hex := fmt.Sprintf("%X", serial)
	dir := filepath.Join(s.caDir(caName), "issued")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := safefile.Write(filepath.Join(dir, hex+".pem"), pki.CertPEM(cert), 0o600); err != nil {
		return nil, err
	}
	idx.Issued = append(idx.Issued, Issued{Serial: hex, Name: name, Subject: cert.Subject.String(), NotAfter: cert.NotAfter, Signed: true})
	if err := s.saveIndex(caName, idx); err != nil {
		return nil, err
	}
	return cert, nil
}

var reSerial = regexp.MustCompile(`^[0-9A-Fa-f]{1,40}$`)

// IssuedPEM is a certificate one of our CAs signed from a request, by its
// serial (hexadecimal), as PEM.
func (s *Store) IssuedPEM(caName, serial string) ([]byte, error) {
	if !reSerial.MatchString(serial) || !SafeName(caName) {
		return nil, fmt.Errorf("there is no certificate %s of CA %s", serial, caName)
	}
	b, err := os.ReadFile(filepath.Join(s.caDir(caName), "issued", strings.ToUpper(serial)+".pem"))
	if err != nil {
		return nil, fmt.Errorf("CA %s keeps no signed certificate with the serial %s", caName, serial)
	}
	return b, nil
}

// checkRequestKey refuses keys too weak for a certificate of ours.
func checkRequestKey(pub any) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("the RSA key of the request has %d bits. At least 2048 bits are necessary", k.N.BitLen())
		}
	case *ecdsa.PublicKey:
		switch k.Curve.Params().BitSize {
		case 256, 384, 521:
		default:
			return fmt.Errorf("the elliptic curve %s of the request is not one of these: P-256, P-384, P-521", k.Curve.Params().Name)
		}
	case ed25519.PublicKey:
	case *mldsa.PublicKey: // ML-DSA-44, -65 or -87 (D345)
	default:
		return fmt.Errorf("the gateway does not sign the key type of the request (%T)", pub)
	}
	return nil
}

// CreateCSR makes a key (kept locally) and a request to be signed elsewhere.
func (s *Store) CreateCSR(name string, subject pki.Subject, sans []string, kt pki.KeyType) ([]byte, error) {
	if err := s.free(name); err != nil {
		return nil, err
	}
	key, err := pki.GenerateKey(kt)
	if err != nil {
		return nil, err
	}
	csr, err := pki.CreateCSR(key, subject, sans)
	if err != nil {
		return nil, err
	}
	k, _ := pki.KeyPEM(key)
	if err := put(filepath.Join(s.private(), name+".pem"), k, 0o600); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.csrDir(), 0o700); err != nil {
		return nil, err
	}
	return csr, safefile.Write(filepath.Join(s.csrDir(), name+".csr"), csr, 0o600)
}

// ImportSigned completes a pending request with the signed certificate.
func (s *Store) ImportSigned(name string, data []byte) ([]Effect, error) {
	kd, err := os.ReadFile(filepath.Join(s.private(), name+".pem"))
	if err != nil {
		return nil, fmt.Errorf("there is no key for %s: %w", name, err)
	}
	key, err := pki.ParseKey(kd)
	if err != nil {
		return nil, err
	}
	certs, err := pki.ParseCerts(data)
	if err != nil {
		return nil, err
	}
	if !pki.KeyMatches(certs[0], key) {
		return nil, errors.New("this certificate is not for the key of the request")
	}
	if err := s.chainFits(chainNames(name, certs[1:]), certs[1:]); err != nil {
		return nil, err
	}
	eff, err := s.writeCert(name, certs[0], nil)
	if err != nil {
		return nil, err
	}
	eff = append(eff, Effect{Kind: "key", Data: kd})
	more, err := s.addChain(name, certs[1:])
	_ = os.Remove(filepath.Join(s.csrDir(), name+".csr"))
	return append(eff, more...), err
}

// chainNames are the names the issuer certificates that came with a
// certificate are stored under: <name>-chain<N>.
func chainNames(name string, chain []*x509.Certificate) []string {
	var out []string
	for i := range chain {
		out = append(out, fmt.Sprintf("%s-chain%d", name, i+1))
	}
	return out
}

// chainFits reports why certificates cannot be stored as trusted CAs under
// the names: one is no CA, or the name is another object's. A trusted CA
// is never replaced by an import: what trusts it names it, LDAP
// authentication among others, which only a superuser sets (D359). The
// same certificate under the same name is there already, and fits.
func (s *Store) chainFits(names []string, certs []*x509.Certificate) error {
	sn, _ := s.Load()
	for i, n := range names {
		c := certs[i]
		if !c.IsCA {
			return fmt.Errorf("%s, in the chain, is not a CA certificate", c.Subject)
		}
		if a := sn.Anchor(n); a != nil && a.Cert != nil && a.Cert.Equal(c) {
			continue
		}
		if err := s.free(n); err != nil {
			return fmt.Errorf("%s, in the chain, cannot be stored as %s: %w", c.Subject, n, err)
		}
	}
	return nil
}

// addChain stores issuer certificates that came with a certificate as
// trusted CAs; chainFits was asked first.
func (s *Store) addChain(name string, chain []*x509.Certificate) ([]Effect, error) {
	var eff []Effect
	for i, n := range chainNames(name, chain) {
		c := chain[i]
		if err := put(s.AnchorPath(n), pki.CertPEM(c), 0o644); err != nil {
			return eff, err
		}
		eff = append(eff, Effect{Kind: "ca", Data: c.Raw})
	}
	return eff, nil
}

// ImportCertKey imports a local certificate with its key: PKCS#12 (with
// passphrase), or PEM/DER certificate(s) plus a PEM/DER key.
func (s *Store) ImportCertKey(name string, certData, keyData []byte, p12Pass string, isP12 bool) ([]Effect, error) {
	if err := s.free(name); err != nil {
		return nil, err
	}
	var key crypto.Signer
	var certs []*x509.Certificate
	var err error
	if isP12 {
		var leaf *x509.Certificate
		var chain []*x509.Certificate
		key, leaf, chain, err = pki.ParsePKCS12(certData, p12Pass)
		if err != nil {
			return nil, err
		}
		certs = append([]*x509.Certificate{leaf}, chain...)
	} else {
		if certs, err = pki.ParseCerts(certData); err != nil {
			return nil, err
		}
		if key, err = pki.ParseKey(keyData); err != nil {
			return nil, err
		}
	}
	if !pki.KeyMatches(certs[0], key) {
		return nil, errors.New("the key does not belong to the certificate")
	}
	if err := s.chainFits(chainNames(name, certs[1:]), certs[1:]); err != nil {
		return nil, err
	}
	eff, err := s.writeCert(name, certs[0], key)
	if err != nil {
		return nil, err
	}
	more, err := s.addChain(name, certs[1:])
	return append(eff, more...), err
}

// ImportPeerCert stores a peer's certificate (public only, for pinning).
func (s *Store) ImportPeerCert(name string, data []byte) ([]Effect, error) {
	if err := s.free(name); err != nil {
		return nil, err
	}
	certs, err := pki.ParseCerts(data)
	if err != nil {
		return nil, err
	}
	return s.writeCert(name, certs[0], nil)
}

// Revoke marks a certificate one of our CAs issued as revoked and publishes
// a new CRL.
func (s *Store) Revoke(caName, serial string, reason int) ([]Effect, error) {
	_, _, idx, err := s.caKey(caName)
	if err != nil {
		return nil, err
	}
	found := false
	for i := range idx.Issued {
		if strings.EqualFold(idx.Issued[i].Serial, serial) {
			idx.Issued[i].Revoked, idx.Issued[i].RevokedAt, idx.Issued[i].Reason = true, s.now(), reason
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("CA %s did not issue serial %s", caName, serial)
	}
	if err := s.saveIndex(caName, idx); err != nil {
		return nil, err
	}
	return s.GenerateCRL(caName)
}

// DeleteCert removes a certificate, its key and any pending request.
func (s *Store) DeleteCert(name string) ([]Effect, error) {
	for _, p := range []string{s.CertPath(name), filepath.Join(s.private(), name+".pem")} {
		if err := remove(p); err != nil {
			return nil, err
		}
	}
	_ = os.Remove(filepath.Join(s.csrDir(), name+".csr"))
	return []Effect{{Kind: "reload"}}, nil
}

// ---- trusted CAs ----------------------------------------------------------------------------

// ImportAnchor imports a CA certificate (or chain) as trusted.
func (s *Store) ImportAnchor(name string, data []byte) ([]Effect, error) {
	if err := s.free(name); err != nil {
		return nil, err
	}
	certs, err := pki.ParseCerts(data)
	if err != nil {
		return nil, err
	}
	// Everything is checked before anything is written.
	var names []string
	for i, c := range certs {
		if !c.IsCA {
			return nil, fmt.Errorf("%s is not a CA certificate. Import it as a peer certificate", c.Subject)
		}
		n := name
		if i > 0 {
			n = fmt.Sprintf("%s-%d", name, i+1)
		}
		names = append(names, n)
	}
	if err := s.chainFits(names, certs); err != nil {
		return nil, err
	}
	var eff []Effect
	for i, c := range certs {
		if err := put(s.AnchorPath(names[i]), pki.CertPEM(c), 0o644); err != nil {
			return eff, err
		}
		eff = append(eff, Effect{Kind: "ca", Data: c.Raw})
	}
	return eff, nil
}

// ImportCRL stores a CRL for a trusted CA after checking its signature,
// and that it takes no revocation back (D361): a CRL is public, so anybody
// can send an old one again. It must not be older than the one stored, nor
// past its next update, nor a delta, which holds only what changed. The
// CRL of a CA of the gateway is signed here and never imported.
func (s *Store) ImportCRL(anchor string, data []byte) ([]Effect, error) {
	sn, _ := s.Load()
	a := sn.Anchor(anchor)
	if a == nil {
		return nil, fmt.Errorf("there is no trusted CA with the name %s", anchor)
	}
	if a.OurCA {
		return nil, fmt.Errorf("%s is a CA of this gateway. The gateway signs its revocation list itself. To revoke a certificate, use Certificate Authorities", anchor)
	}
	crl, err := pki.ParseCRL(data)
	if err != nil {
		return nil, err
	}
	if err := crl.CheckSignatureFrom(a.Cert); err != nil {
		return nil, fmt.Errorf("this CRL was not signed by %s", anchor)
	}
	if pki.IsDeltaCRL(crl) {
		return nil, errors.New("this is a delta CRL. It contains only the changes since the last full CRL. Import the full CRL")
	}
	if now := s.now(); !crl.NextUpdate.IsZero() && now.After(crl.NextUpdate) {
		return nil, fmt.Errorf("this CRL is out of date. The next CRL was due on %s. Get the current CRL from the CA", crl.NextUpdate.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if old := a.CRL; old != nil && old.CheckSignatureFrom(a.Cert) == nil && olderCRL(crl, old) {
		return nil, fmt.Errorf("this CRL (%s) is older than the stored CRL (%s). With this CRL, the gateway will accept again the certificates that were revoked after it", crlName(crl), crlName(old))
	}
	// What was checked is what is stored: nothing else that came with it.
	data = pki.CRLPEM(crl)
	if err := put(filepath.Join(s.x509crl(), anchor+".crl"), data, 0o644); err != nil {
		return nil, err
	}
	return []Effect{{Kind: "crl", Data: data}}, nil
}

// olderCRL reports whether a CRL is older than another of the same CA: by
// the number, which only grows (RFC 5280 §5.2.3), then by the date.
func olderCRL(crl, than *x509.RevocationList) bool {
	if crl.Number != nil && than.Number != nil {
		if c := crl.Number.Cmp(than.Number); c != 0 {
			return c < 0
		}
	}
	return crl.ThisUpdate.Before(than.ThisUpdate)
}

func crlName(crl *x509.RevocationList) string {
	at := "of " + crl.ThisUpdate.UTC().Format("2006-01-02 15:04 UTC")
	if crl.Number != nil {
		return "number " + crl.Number.String() + " " + at
	}
	return at
}

// DeleteAnchor removes a trusted CA (and its CRL).
func (s *Store) DeleteAnchor(name string) ([]Effect, error) {
	for _, p := range []string{s.AnchorPath(name), filepath.Join(s.x509crl(), name+".crl")} {
		if err := remove(p); err != nil {
			return nil, err
		}
	}
	return []Effect{{Kind: "reload"}}, nil
}

// ---- export ---------------------------------------------------------------------------------

// Export kinds.
const (
	ExportCert  = "certificate"
	ExportChain = "certificate + chain"
	ExportCSR   = "request (CSR)"
	ExportDER   = "certificate (DER)"
	ExportP12   = "PKCS#12 with key"
)

// Export returns a certificate object in one of the export formats.
// Source says which list an export comes from: a CA and its trusted copy
// share a name.
type Source int

const (
	SrcCert   Source = iota // Certificates (ours, a peer's, or a pending request)
	SrcCA                   // our Certificate Authorities
	SrcAnchor               // Trusted CAs
)

// ExportFormats are the formats an object can be exported in, in menu order:
// a CA's key never leaves the box, a request has only itself, a chain only
// when there is one.
func (s *Store) ExportFormats(src Source, name string) []string {
	sn, _ := s.Load()
	switch src {
	case SrcCert:
		c := sn.Cert(name)
		switch {
		case c == nil:
			return nil
		case c.Pending:
			return []string{ExportCSR}
		case c.HasKey:
			return []string{ExportCert, ExportChain, ExportDER, ExportP12}
		}
		return []string{ExportCert, ExportChain, ExportDER}
	case SrcCA:
		ca := sn.CA(name)
		switch {
		case ca == nil:
			return nil
		case ca.Cert == nil:
			return []string{ExportCSR}
		case len(ca.Chain) > 0:
			return []string{ExportCert, ExportChain, ExportDER}
		}
		return []string{ExportCert, ExportDER}
	case SrcAnchor:
		if sn.Anchor(name) == nil {
			return nil
		}
		return []string{ExportCert, ExportDER}
	}
	return nil
}

// ExportFrom exports one object of a list in one of its ExportFormats.
func (s *Store) ExportFrom(src Source, name, kind, pass string) ([]byte, error) {
	ok := false
	for _, f := range s.ExportFormats(src, name) {
		ok = ok || f == kind
	}
	if !ok {
		return nil, fmt.Errorf("%s cannot be exported as %s", name, kind)
	}
	sn, _ := s.Load()
	switch src {
	case SrcCA:
		ca := sn.CA(name)
		switch kind {
		case ExportCSR:
			return ca.CSR, nil
		case ExportCert:
			return pki.CertPEM(ca.Cert), nil
		case ExportDER:
			return ca.Cert.Raw, nil
		case ExportChain: // the CA, then its issuers up to the root
			return pki.CertPEM(append([]*x509.Certificate{ca.Cert}, ca.Chain...)...), nil
		}
	case SrcAnchor:
		a := sn.Anchor(name)
		if kind == ExportDER {
			return a.Cert.Raw, nil
		}
		return pki.CertPEM(a.Cert), nil
	case SrcCert:
		if kind == ExportDER {
			return sn.Cert(name).Cert.Raw, nil
		}
		return s.Export(name, kind, pass)
	}
	return nil, fmt.Errorf("unknown export format %q", kind)
}

func (s *Store) Export(name, kind, pass string) ([]byte, error) {
	sn, _ := s.Load()
	c := sn.Cert(name)
	var ca *CA
	if c == nil {
		if ca = sn.CA(name); ca == nil {
			return nil, fmt.Errorf("there is no certificate or CA with the name %s", name)
		}
	}
	switch kind {
	case ExportCSR:
		if c != nil && c.Pending {
			return c.CSR, nil
		}
		if ca != nil && ca.CSR != nil {
			return ca.CSR, nil
		}
		return nil, errors.New("there is no pending request")
	case ExportCert:
		if ca != nil {
			return pki.CertPEM(ca.Cert), nil
		}
		if c.Cert == nil {
			return nil, errors.New("the certificate is not imported yet")
		}
		return pki.CertPEM(c.Cert), nil
	case ExportChain, ExportP12:
		if c == nil || c.Cert == nil {
			return nil, errors.New("select a certificate")
		}
		chain := s.chainOf(sn, c.Cert)
		if kind == ExportChain {
			return pki.CertPEM(append([]*x509.Certificate{c.Cert}, chain...)...), nil
		}
		kd, err := os.ReadFile(filepath.Join(s.private(), name+".pem"))
		if err != nil {
			return nil, errors.New("this certificate has no private key here")
		}
		key, err := pki.ParseKey(kd)
		if err != nil {
			return nil, err
		}
		if pass == "" {
			return nil, errors.New("a passphrase is necessary for PKCS#12")
		}
		return pki.EncodePKCS12(key, c.Cert, chain, pass)
	}
	return nil, fmt.Errorf("unknown export format %q", kind)
}

// chainOf finds the issuers of cert among our CAs and the trusted CAs.
func (s *Store) chainOf(sn *Snapshot, cert *x509.Certificate) []*x509.Certificate {
	var pool []*x509.Certificate
	for _, ca := range sn.CAs {
		if ca.Cert != nil {
			pool = append(pool, ca.Cert)
		}
	}
	for _, a := range sn.Anchors {
		pool = append(pool, a.Cert)
	}
	var chain []*x509.Certificate
	cur := cert
	for i := 0; i < 8; i++ {
		var next *x509.Certificate
		for _, p := range pool {
			if cur.CheckSignatureFrom(p) == nil && !p.Equal(cur) {
				next = p
				break
			}
		}
		if next == nil {
			break
		}
		chain = append(chain, next)
		if pki.Describe(next).SelfSigned {
			break
		}
		cur = next
	}
	return chain
}

// ExpiryItem is something of the PKI that stops being valid at a date:
// a certificate, a CA, a trusted CA, or the CRL of a trusted CA, which
// must be refreshed by its next update (D317), or of one of our CAs,
// which vgwd signs again before then (D342).
type ExpiryItem struct {
	Kind string
	Name string
	At   time.Time
}

// Kinds of ExpiryItem, in the words an admin reads.
const (
	KindCert      = "certificate"
	KindCA        = "CA"
	KindTrustedCA = "trusted CA"
	KindCRL       = "CRL of trusted CA"
	KindOwnCRL    = "CRL of CA"
)

// Expiring lists what expires within d of now, or has expired, soonest
// first. The trusted copy of one of the gateway's own CAs is listed once,
// as the CA, and its CRL as the CA's; a CRL with no next update never goes
// stale, and one that outlives its CA is not listed (the CA is).
func (sn *Snapshot) Expiring(now time.Time, d time.Duration) []ExpiryItem {
	var out []ExpiryItem
	add := func(kind, name string, at time.Time) {
		if !at.IsZero() && at.Before(now.Add(d)) {
			out = append(out, ExpiryItem{Kind: kind, Name: name, At: at})
		}
	}
	for _, c := range sn.Certs {
		if c.Cert != nil {
			add(KindCert, c.Name, c.Cert.NotAfter)
		}
	}
	for _, c := range sn.CAs {
		if c.Cert != nil {
			add(KindCA, c.Name, c.Cert.NotAfter)
			if c.CRL != nil && c.CRL.NextUpdate.Before(c.Cert.NotAfter) {
				add(KindOwnCRL, c.Name, c.CRL.NextUpdate)
			}
		}
	}
	for _, a := range sn.Anchors {
		if a.OurCA {
			continue
		}
		if a.Cert != nil {
			add(KindTrustedCA, a.Name, a.Cert.NotAfter)
		}
		if a.CRL != nil {
			add(KindCRL, a.Name, a.CRL.NextUpdate)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}
