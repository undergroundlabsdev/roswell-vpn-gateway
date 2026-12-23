// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/pkistore"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/supervise"
)

// The web interface's certificates (D346). vgw-web is handed a classical
// certificate, always: the gateway's own, made at install, or one of the
// PKI that this gateway's section of the configuration names; and, when
// one is named, an ML-DSA certificate, which it serves only to browsers
// that offer ML-DSA. Each goes over as a pipe that holds the certificate
// (with the CAs of the gateway between it and its root) or its key; vgw-web
// can open no file of the PKI itself.

// webState is what vgw-web was last started with.
type webState struct {
	mu  sync.Mutex
	sup *supervise.Manager
	// want is the choice of the configuration last applied.
	want config.WebCertificates
	// started: vgw-web runs with sum.
	started bool
	sum     [32]byte
}

// webPart is one certificate, as PEM, with its key.
type webPart struct{ cert, key []byte }

// p256Warning says why a CA key on ECDSA P-256 is a risk for a web
// certificate (D346). A warning, not a refusal.
const p256Warning = "Chrome and Edge plan to stop their trust in CA keys on ECDSA P-256 from 2027-03-15. They do not say if this also applies to your own CAs. A CA with an ECDSA P-384 key prevents this problem"

// webChain finds the CAs the gateway holds above a certificate, nearest
// first: its own CAs and the trusted ones, matched by name and signature.
func webChain(sn *pkistore.Snapshot, leaf *x509.Certificate) []*x509.Certificate {
	var held []*x509.Certificate
	for _, ca := range sn.CAs {
		if ca.Cert != nil {
			held = append(held, ca.Cert)
			held = append(held, ca.Chain...)
		}
	}
	for _, a := range sn.Anchors {
		if a.Cert != nil {
			held = append(held, a.Cert)
		}
	}
	var out []*x509.Certificate
	at := leaf
	for len(out) < 8 && !bytes.Equal(at.RawIssuer, at.RawSubject) {
		var next *x509.Certificate
		for _, c := range held {
			if bytes.Equal(c.RawSubject, at.RawIssuer) && at.CheckSignatureFrom(c) == nil {
				next = c
				break
			}
		}
		if next == nil {
			break
		}
		out = append(out, next)
		at = next
	}
	return out
}

// WebP256 names the CAs on ECDSA P-256 above a certificate of the PKI,
// for the warning (D346).
func webP256(sn *pkistore.Snapshot, leaf *x509.Certificate) []string {
	var out []string
	for _, ca := range webChain(sn, leaf) {
		if pki.IsP256(ca.PublicKey) {
			out = append(out, pki.DN(ca.RawSubject))
		}
	}
	return out
}

// webPEM is a certificate of the PKI with its key, ready for vgw-web: the
// certificate and the CAs between it and its root (the root itself is
// what the browser must trust, and is not sent), the key as PKCS#8 as Go
// writes it (an imported ML-DSA key may be in OpenSSL's form).
func (d *daemon) webPEM(sn *pkistore.Snapshot, name string, mldsaKey bool) (webPart, error) {
	c := sn.Cert(name)
	switch {
	case c == nil || c.Cert == nil:
		return webPart{}, fmt.Errorf("there is no certificate %q in the PKI", name)
	case !c.HasKey:
		return webPart{}, fmt.Errorf("certificate %q has no private key here", name)
	case mldsaKey && pki.MLDSALevel(c.Cert.PublicKey) == 0:
		return webPart{}, fmt.Errorf("certificate %q has an %s key, not an ML-DSA key", name, pki.PublicKeyType(c.Cert.PublicKey))
	case !mldsaKey && pki.PostQuantum(c.Cert.PublicKey):
		return webPart{}, fmt.Errorf("certificate %q has an %s key. Browsers that do not offer ML-DSA cannot use it. Select it as the ML-DSA certificate", name, pki.PublicKeyType(c.Cert.PublicKey))
	}
	raw, err := os.ReadFile(d.pki.KeyPath(name))
	if err != nil {
		return webPart{}, err
	}
	key, err := pki.ParseKey(raw)
	if err != nil {
		return webPart{}, fmt.Errorf("the key of %q: %w", name, err)
	}
	if !pki.KeyMatches(c.Cert, key) {
		return webPart{}, fmt.Errorf("the key of %q does not match its certificate", name)
	}
	keyPEM, err := pki.KeyPEM(key)
	if err != nil {
		return webPart{}, err
	}
	chain := []*x509.Certificate{c.Cert}
	for _, ca := range webChain(sn, c.Cert) {
		if !bytes.Equal(ca.RawIssuer, ca.RawSubject) {
			chain = append(chain, ca)
		}
	}
	return webPart{cert: pki.CertPEM(chain...), key: keyPEM}, nil
}

// checkWeb finds what keeps a gateway's choice of web certificates from
// being served (D346): this gateway's, and the other member's, whose
// section may be edited here; the PKI is the same on both.
func (d *daemon) checkWeb(sn *pkistore.Snapshot, c *config.Config) []string {
	var out []string
	for i, view := range c.EveryView() {
		if view.Web.Empty() {
			continue
		}
		where := "Web certificates: "
		if i > 0 {
			where = "Gateway " + view.GatewayName() + ", web certificates: "
		}
		for _, w := range []struct {
			name  string
			mldsa bool
		}{{view.Web.Classical, false}, {view.Web.MLDSA, true}} {
			if w.name == "" {
				continue
			}
			if _, err := d.webPEM(sn, w.name, w.mldsa); err != nil {
				out = append(out, where+err.Error())
				continue
			}
			if cert := sn.Cert(w.name).Cert; d.now().After(cert.NotAfter) {
				out = append(out, where+fmt.Sprintf("certificate %q expired on %s", w.name, cert.NotAfter.Format("2006-01-02")))
			}
		}
	}
	return out
}

// webParts are what vgw-web is to be given now: the classical certificate
// and, when one is chosen, the ML-DSA one. A chosen certificate that
// cannot be read is replaced by the gateway's own, or left out for
// ML-DSA, and said in the log: the web interface never stays away for it.
func (d *daemon) webParts(want config.WebCertificates) []webPart {
	var sn *pkistore.Snapshot
	if want.Classical != "" || want.MLDSA != "" {
		var err error
		if sn, err = d.pki.Load(); err != nil {
			log.Printf("web certificates: the PKI cannot be read: %v; the gateway's own certificate is served", err)
			want = config.WebCertificates{}
		}
	}
	var parts []webPart
	if want.Classical != "" {
		p, err := d.webPEM(sn, want.Classical, false)
		if err != nil {
			log.Printf("web certificates: %v; the gateway's own certificate is served instead", err)
		} else {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		dir := filepath.Join(d.lx.StateDir, identity.Dir)
		cert, cerr := os.ReadFile(filepath.Join(dir, "web.crt"))
		key, kerr := os.ReadFile(filepath.Join(dir, "web.key"))
		if err := errors.Join(cerr, kerr); err != nil {
			log.Printf("web certificate: %v", err)
		}
		parts = append(parts, webPart{cert: cert, key: key})
	}
	if want.MLDSA != "" {
		p, err := d.webPEM(sn, want.MLDSA, true)
		if err != nil {
			log.Printf("web certificates: %v; no ML-DSA certificate is served", err)
		} else {
			parts = append(parts, p)
		}
	}
	return parts
}

func webSum(parts []webPart) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s%d:%s", len(p.cert), p.cert, len(p.key), p.key)
	}
	var s [32]byte
	copy(s[:], h.Sum(nil))
	return s
}

// refreshWeb takes the web certificates of a configuration being applied,
// and restarts vgw-web when what it would be given has changed: another
// choice, or a certificate renewed. Sessions are kept in vgw-api.
func (d *daemon) refreshWeb(c *config.Config) {
	if d.web == nil {
		return
	}
	d.web.mu.Lock()
	if c != nil {
		d.web.want = config.WebCertificates{}
		if !c.Web.Empty() {
			d.web.want = *c.Web
		}
	}
	want, started, sum, sup := d.web.want, d.web.started, d.web.sum, d.web.sup
	d.web.mu.Unlock()
	if !started || sup == nil {
		return
	}
	if webSum(d.webParts(want)) == sum {
		return
	}
	classical, pq := want.Classical, want.MLDSA
	if classical == "" {
		classical = "the gateway's own"
	}
	if pq == "" {
		pq = "none"
	}
	log.Printf("the web interface's certificates changed (classical: %s, ML-DSA: %s): the web server is restarted", classical, pq)
	sup.Restart("vgw-web")
}

// webFiles gives vgw-web its certificates as pipes, and notes what it was
// given. The pipes' write ends are filled and closed here; vgw-web reads
// each to its end.
func (d *daemon) webFiles() ([]*os.File, error) {
	d.web.mu.Lock()
	want := d.web.want
	d.web.mu.Unlock()
	parts := d.webParts(want)
	var files []*os.File
	for _, p := range parts {
		for _, data := range [][]byte{p.cert, p.key} {
			r, w, err := os.Pipe()
			if err != nil {
				for _, f := range files {
					f.Close()
				}
				return nil, err
			}
			go func(w *os.File, data []byte) {
				_, _ = w.Write(data)
				w.Close()
			}(w, data)
			files = append(files, r)
		}
	}
	d.web.mu.Lock()
	d.web.started, d.web.sum = true, webSum(parts)
	d.web.mu.Unlock()
	return files, nil
}

// startWeb opens port 443 on the management interface and starts vgw-web
// as its own user, with the port and its certificates and keys handed over
// as open files. vgw-web can open none of them itself.
func (d *daemon) startWeb(ctx context.Context, lx *platform.Linux, sup *supervise.Manager, mgmtPort string, webUID, webGID uint32) error {
	ln, err := lx.ListenManagement(ctx, mgmtPort, 443)
	if err != nil {
		return err
	}
	sock, err := ln.File()
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	prog := filepath.Join(filepath.Dir(self), "vgw-web")
	d.web.mu.Lock()
	d.web.sup = sup
	d.web.mu.Unlock()
	sup.EnsureFunc("vgw-web", prog, func() *exec.Cmd {
		files, err := d.webFiles()
		if err != nil {
			log.Printf("web certificates: %v", err)
		}
		argv := []string{prog}
		// 3 the socket, 4 and 5 the classical certificate and its key,
		// 6 and 7 the ML-DSA ones.
		if len(files) == 4 {
			argv = append(argv, "-mldsa")
		}
		cmd := lx.ChildCommand(argv, []string{"PATH=/usr/sbin:/usr/bin"}, webUID, webGID, nil, append([]*os.File{sock}, files...))
		supervise.CloseOnceStarted(cmd, files)
		return cmd
	})
	return nil
}

// webWarning is the warning for a certificate of the PKI chosen, or to be
// chosen, for the web interface (D346); empty when none is due.
func webWarning(sn *pkistore.Snapshot, c *x509.Certificate) string {
	cas := webP256(sn, c)
	if len(cas) == 0 {
		return ""
	}
	return fmt.Sprintf("the CA %s above it has an ECDSA P-256 key: %s", strings.Join(cas, ", "), p256Warning)
}

// webText says, for vgw pki list, which certificates serve the web
// interfaces of the cluster's members, and warns of a CA on ECDSA P-256
// above one (D346). used gives, by certificate, the web interfaces that
// use it.
func webText(sn *pkistore.Snapshot, every map[string]config.WebCertificates) (text string, used map[string][]string) {
	var b strings.Builder
	used = map[string][]string{}
	var names []string
	for n := range every {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, gw := range names {
		w := every[gw]
		label := gw
		if label == "" {
			label = "this gateway"
		}
		classical := w.Classical
		if classical == "" {
			classical = "the gateway's own"
		}
		pq := w.MLDSA
		if pq == "" {
			pq = "none"
		}
		fmt.Fprintf(&b, "Web interface of %s: classical certificate %s, ML-DSA certificate %s\n", label, classical, pq)
		for _, n := range w.Names() {
			kind := "classical"
			if n == w.MLDSA {
				kind = "ML-DSA"
			}
			used[n] = append(used[n], label+" ("+kind+")")
			if c := sn.Cert(n); c != nil && c.Cert != nil {
				if msg := webWarning(sn, c.Cert); msg != "" {
					fmt.Fprintf(&b, "  Warning: certificate %s: %s.\n", n, msg)
				}
			}
		}
	}
	return b.String(), used
}
