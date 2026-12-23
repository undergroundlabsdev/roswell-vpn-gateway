// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"crypto/tls"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/model"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/platform"
)

// The key type is chosen where a CA or a certificate is made (D345): a CA
// is ECDSA P-384 unless asked, a certificate of the CA's kind; the list
// says each one's key.
func TestKeyTypeOfCAsAndCertificates(t *testing.T) {
	dir := t.TempDir()
	d := &daemon{lx: &platform.Linux{StateDir: dir}, pki: pkiStore(dir)}
	ask := func(req control.Request) control.Response {
		t.Helper()
		req.Op = control.OpPKI
		return d.handlePKI(req)
	}
	for _, req := range []control.Request{
		{Sub: control.PKICACreate, Name: "ec-ca"},
		{Sub: control.PKICACreate, Name: "pq-ca", KeyType: "mldsa87"},
		{Sub: control.PKIIssue, Name: "gw-ec", CA: "ec-ca", SANs: []string{"172.30.104.11"}},
		{Sub: control.PKIIssue, Name: "gw-ec384", CA: "ec-ca", SANs: []string{"172.30.104.11"}, KeyType: "ecdsa-p384"},
		{Sub: control.PKIIssue, Name: "gw-pq", CA: "pq-ca", SANs: []string{"198.18.6.11"}},
		// ML-DSA-65 and -87, and either from an ML-DSA CA; a certificate
		// is of its CA's level unless asked (D346, the user, 2026-12-08).
		{Sub: control.PKICACreate, Name: "pq65-ca", KeyType: "mldsa65"},
		{Sub: control.PKIIssue, Name: "gw-pq65", CA: "pq65-ca", SANs: []string{"198.18.6.11"}},
		{Sub: control.PKIIssue, Name: "gw-pq65-87", CA: "pq65-ca", SANs: []string{"198.18.6.11"}, KeyType: "mldsa87"},
		{Sub: control.PKIIssue, Name: "gw-pq87-65", CA: "pq-ca", SANs: []string{"198.18.6.11"}, KeyType: "mldsa65"},
	} {
		if r := ask(req); !r.OK {
			t.Fatalf("%s %s: %s", req.Sub, req.Name, r.Error)
		}
	}
	for _, req := range []control.Request{
		{Sub: control.PKICACreate, Name: "x", KeyType: "mldsa99"},
		{Sub: control.PKICACreate, Name: "x", KeyType: "rsa2048"},
		{Sub: control.PKIIssue, Name: "x", CA: "pq65-ca", KeyType: "ecdsa-p384"},
		{Sub: control.PKIIssue, Name: "x", CA: "ec-ca", KeyType: "mldsa65"},
		{Sub: control.PKIIssue, Name: "x", CA: "pq-ca", KeyType: "ecdsa-p256"},
		{Sub: control.PKIIssue, Name: "x", CA: "ec-ca", KeyType: "mldsa87"},
		// ML-DSA-44 is not made (D346).
		{Sub: control.PKICACreate, Name: "x", KeyType: "mldsa44"},
		{Sub: control.PKIIssue, Name: "x", CA: "pq-ca", KeyType: "mldsa44"},
	} {
		if r := ask(req); r.OK {
			t.Errorf("%s %s %s accepted", req.Sub, req.CA, req.KeyType)
		}
	}
	keys := map[string]string{}
	r := ask(control.Request{Sub: control.PKIList})
	for _, it := range r.PKI {
		keys[it.Kind+" "+it.Name] = it.KeyType
	}
	for k, want := range map[string]string{"ca ec-ca": "ECDSA P-384", "ca pq-ca": "ML-DSA-87", "cert gw-ec": "ECDSA P-256",
		"cert gw-ec384": "ECDSA P-384", "cert gw-pq": "ML-DSA-87", "trusted pq-ca": "ML-DSA-87",
		"ca pq65-ca": "ML-DSA-65", "cert gw-pq65": "ML-DSA-65", "cert gw-pq65-87": "ML-DSA-87", "cert gw-pq87-65": "ML-DSA-65"} {
		if keys[k] != want {
			t.Errorf("%s: %q, not %q (%v)", k, keys[k], want, keys)
		}
	}
	if !strings.Contains(r.Text, "ML-DSA-87 (post-quantum), 2 issued") || !strings.Contains(r.Text, "ML-DSA-65 (post-quantum), 2 issued") ||
		!strings.Contains(r.Text, "ML-DSA-65 (post-quantum), 198.18.6.11") || strings.Contains(r.Text, "ECDSA P-384 (post-quantum)") || strings.Contains(r.Text, "ML-DSA-44") {
		t.Errorf("list:\n%s", r.Text)
	}
}

// A VPN Connection with ML-DSA certificates needs IKE fragmentation: an
// own profile with it off is named at a commit; the built-in ones have it
// (D345).
func TestMLDSANeedsFragmentation(t *testing.T) {
	dir := t.TempDir()
	d := &daemon{lx: &platform.Linux{StateDir: dir}, pki: pkiStore(dir)}
	for _, req := range []control.Request{
		{Op: control.OpPKI, Sub: control.PKICACreate, Name: "ec-ca"},
		{Op: control.OpPKI, Sub: control.PKICACreate, Name: "pq-ca", KeyType: "mldsa87"},
		{Op: control.OpPKI, Sub: control.PKIIssue, Name: "gw-ec", CA: "ec-ca", SANs: []string{"198.18.6.11"}},
		{Op: control.OpPKI, Sub: control.PKIIssue, Name: "gw-pq", CA: "pq-ca", SANs: []string{"198.18.6.11"}},
	} {
		if r := d.handlePKI(req); !r.OK {
			t.Fatal(r.Error)
		}
	}
	vpn := func(name, cert, ca, profile string) config.VPNConnection {
		return config.VPNConnection{Name: name, OutsideInterface: "OUT-0003", LocalAddress: "198.18.6.11", IKEProfile: profile,
			Auth: model.Auth{Local: model.AuthSide{Method: "certificate", Cert: cert}, Peer: model.AuthSide{Method: "certificate", CA: ca}}}
	}
	c := &config.Config{
		IKEProfiles: []model.IKEProfile{{Name: "no-frag"}, {Name: "frag", Fragmentation: true}},
		VPNConnections: []config.VPNConnection{
			vpn("pq-nofrag", "gw-pq", "pq-ca", "no-frag"),
			vpn("pq-peer-nofrag", "gw-ec", "pq-ca", "no-frag"),
			vpn("pq-frag", "gw-pq", "pq-ca", "frag"),
			vpn("pq-builtin", "gw-pq", "pq-ca", "p1-NSA-CNSA2-GCM-256"),
			vpn("ec-nofrag", "gw-ec", "ec-ca", "no-frag"),
		},
	}
	got := strings.Join(d.checkPKI(c), "\n")
	for _, name := range []string{"pq-nofrag:", "pq-peer-nofrag:"} {
		if !strings.Contains(got, "VPN Connection "+name+" its ML-DSA certificates") {
			t.Errorf("%s not named:\n%s", name, got)
		}
	}
	for _, name := range []string{"pq-frag:", "pq-builtin:", "ec-nofrag:"} {
		if strings.Contains(got, "VPN Connection "+name) {
			t.Errorf("%s named:\n%s", name, got)
		}
	}
}

// pkiFor is a daemon with a PKI made by its own requests.
func pkiFor(t *testing.T, reqs ...control.Request) *daemon {
	t.Helper()
	dir := t.TempDir()
	d := &daemon{lx: &platform.Linux{StateDir: dir}, pki: pkiStore(dir)}
	for _, req := range reqs {
		req.Op = control.OpPKI
		if r := d.handlePKI(req); !r.OK {
			t.Fatalf("%s %s: %s", req.Sub, req.Name, r.Error)
		}
	}
	return d
}

// A VPN Connection whose own certificate is ML-DSA accepts only a peer
// that signs with ML-DSA, ML-DSA-87 under a CNSA 2.0 profile (D346): a
// commit names what would let no peer in, and the renderer is told each
// certificate's key.
func TestMLDSAPeerMustSignWithMLDSA(t *testing.T) {
	d := pkiFor(t,
		control.Request{Sub: control.PKICACreate, Name: "ec-ca"},
		control.Request{Sub: control.PKICACreate, Name: "pq87-ca", KeyType: "mldsa87"},
		control.Request{Sub: control.PKICACreate, Name: "pq65-ca", KeyType: "mldsa65"},
		control.Request{Sub: control.PKIIssue, Name: "gw-ec", CA: "ec-ca", SANs: []string{"198.18.6.11"}},
		control.Request{Sub: control.PKIIssue, Name: "gw-pq", CA: "pq87-ca", SANs: []string{"198.18.6.11"}},
		control.Request{Sub: control.PKIIssue, Name: "gw-pq65", CA: "pq65-ca", SANs: []string{"198.18.6.11"}},
	)
	vpn := func(name, cert, peerMethod, ca, profile string) config.VPNConnection {
		v := config.VPNConnection{Name: name, OutsideInterface: "OUT-0003", LocalAddress: "198.18.6.11", IKEProfile: profile,
			Auth: model.Auth{Local: model.AuthSide{Method: "certificate", Cert: cert}, Peer: model.AuthSide{Method: peerMethod, CA: ca}}}
		return v
	}
	c := &config.Config{
		IKEProfiles: []model.IKEProfile{{Name: "cnsa2-copy", Fragmentation: true, AdditionalKE: []string{"mlkem1024"}, PQRequired: true},
			{Name: "pq-optional", Fragmentation: true, AdditionalKE: []string{"mlkem1024"}}},
		VPNConnections: []config.VPNConnection{
			vpn("ok-any", "gw-pq", "certificate", "pq65-ca", "p1-NIST-SP800-77r1"),
			vpn("ok-cnsa2", "gw-pq", "certificate", "pq87-ca", "p1-NSA-CNSA2-GCM-256"),
			vpn("ok-65-own", "gw-pq65", "certificate", "pq87-ca", "pq-optional"),
			vpn("ok-ecdsa-own", "gw-ec", "certificate", "ec-ca", "p1-NSA-CNSA2-GCM-256"),
			vpn("bad-ec-ca", "gw-pq", "certificate", "ec-ca", "p1-NIST-SP800-77r1"),
			vpn("bad-cnsa2-65", "gw-pq", "certificate", "pq65-ca", "p1-NSA-CNSA2-GCM-256"),
			vpn("bad-copy-65", "gw-pq65", "certificate", "pq65-ca", "cnsa2-copy"),
		},
	}
	got := strings.Join(d.checkPKI(c), "\n")
	for _, name := range []string{"ok-any", "ok-cnsa2", "ok-65-own", "ok-ecdsa-own"} {
		if strings.Contains(got, "VPN Connection "+name+":") {
			t.Errorf("%s named:\n%s", name, got)
		}
	}
	for name, want := range map[string]string{
		"bad-ec-ca":    `the peer must sign with ML-DSA. But trusted CA "ec-ca" has an ECDSA P-384 key`,
		"bad-cnsa2-65": `the peer must sign with ML-DSA-87 (IKE Crypto Profile p1-NSA-CNSA2-GCM-256 is a CNSA 2.0 profile). But trusted CA "pq65-ca" has an ML-DSA-65 key`,
		"bad-copy-65":  "ML-DSA-87 (IKE Crypto Profile cnsa2-copy is a CNSA 2.0 profile)",
	} {
		if !strings.Contains(got, "VPN Connection "+name+": ") || !strings.Contains(got, want) {
			t.Errorf("%s: %q not said:\n%s", name, want, got)
		}
	}
	// What the renderer is told.
	if l := pki.MLDSALevel(d.certKey("gw-pq")); l != 87 {
		t.Errorf("gw-pq: level %d", l)
	}
	if k := d.certKey("gw-ec"); k == nil || pki.MLDSALevel(k) != 0 {
		t.Errorf("gw-ec: %T", k)
	}
	if d.certKey("none") != nil || d.certKey("../x") != nil {
		t.Error("a key for no certificate")
	}
}

// The web interface's certificates (D346): a commit names a choice that
// cannot be served; the list says which certificate serves which web
// interface, and warns of a CA on ECDSA P-256 above one; a certificate in
// use there is not deleted.
func TestWebCertificatesOfThePKI(t *testing.T) {
	d := pkiFor(t,
		control.Request{Sub: control.PKICACreate, Name: "ec-ca"},
		control.Request{Sub: control.PKICACreate, Name: "p256-ca", KeyType: "ecdsa-p256"},
		control.Request{Sub: control.PKICACreate, Name: "pq-ca", KeyType: "mldsa87"},
		control.Request{Sub: control.PKIIssue, Name: "web-ec", CA: "ec-ca", SANs: []string{"172.30.10.111"}},
		control.Request{Sub: control.PKIIssue, Name: "web-p256", CA: "p256-ca", SANs: []string{"172.30.10.111"}},
		control.Request{Sub: control.PKIIssue, Name: "web-pq", CA: "pq-ca", SANs: []string{"172.30.10.111"}},
	)
	sn, err := d.pki.Load()
	if err != nil {
		t.Fatal(err)
	}
	check := func(w config.WebCertificates) string {
		return strings.Join(d.checkWeb(sn, &config.Config{Web: &w}), "\n")
	}
	for _, w := range []config.WebCertificates{{}, {Classical: "web-ec"}, {MLDSA: "web-pq"}, {Classical: "web-p256", MLDSA: "web-pq"}} {
		if got := check(w); got != "" {
			t.Errorf("%+v: %s", w, got)
		}
	}
	for w, want := range map[config.WebCertificates]string{
		{Classical: "web-pq"}:  `certificate "web-pq" has an ML-DSA-87 key. Browsers that do not offer ML-DSA cannot use it`,
		{MLDSA: "web-ec"}:      `certificate "web-ec" has an ECDSA P-256 key, not an ML-DSA key`,
		{Classical: "nowhere"}: `there is no certificate "nowhere" in the PKI`,
		{MLDSA: "pq-ca"}:       `there is no certificate "pq-ca" in the PKI`,
	} {
		if got := check(w); !strings.Contains(got, want) {
			t.Errorf("%+v: %q, want %q", w, got, want)
		}
	}
	// What vgw-web is given: the certificate, and the key as Go writes it.
	part, err := d.webPEM(sn, "web-pq", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(part.cert, part.key); err != nil {
		t.Errorf("not a pair for crypto/tls: %v", err)
	}
	if strings.Count(string(part.cert), "BEGIN CERTIFICATE") != 1 {
		t.Errorf("a root CA sent along:\n%s", part.cert)
	}
	// The warning, for a certificate under a CA on ECDSA P-256 only.
	for name, want := range map[string]bool{"web-p256": true, "web-ec": false, "web-pq": false} {
		if got := webWarning(sn, sn.Cert(name).Cert); (got != "") != want || want && !strings.Contains(got, "2027-03-15") {
			t.Errorf("%s: %q", name, got)
		}
	}
	text, used := webText(sn, map[string]config.WebCertificates{"roswell-gw1": {Classical: "web-p256", MLDSA: "web-pq"}, "roswell-gw2": {}})
	if !strings.Contains(text, "Web interface of roswell-gw1: classical certificate web-p256, ML-DSA certificate web-pq\n") ||
		!strings.Contains(text, "Web interface of roswell-gw2: classical certificate the gateway's own, ML-DSA certificate none\n") ||
		!strings.Contains(text, "  Warning: certificate web-p256: the CA CN=p256-ca above it has an ECDSA P-256 key") {
		t.Errorf("text:\n%s", text)
	}
	if strings.Join(used["web-pq"], ",") != "roswell-gw1 (ML-DSA)" || strings.Join(used["web-p256"], ",") != "roswell-gw1 (classical)" {
		t.Errorf("used: %v", used)
	}
}
