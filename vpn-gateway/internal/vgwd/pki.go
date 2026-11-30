// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/pkistore"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/vpnrender"
)

// The gateway's PKI for VPN Connections: one store, kept by vgwd and
// readable by root only. It is separate from ClusterCA and the gateway's
// own certificates (INSTALL §4), which are never used for IKE.
//
// Each IKE daemon is given only the certificates, keys and CAs its own VPN
// Connections name (D47).
func pkiStore(stateDir string) *pkistore.Store {
	root := filepath.Join(stateDir, "pki")
	// Private keys live below: root only, whatever the store itself sets.
	_ = os.MkdirAll(root, 0o700)
	_ = os.Chmod(root, 0o700)
	return &pkistore.Store{SwanctlDir: filepath.Join(root, "store"), ToolDir: filepath.Join(root, "ca")}
}

var rePKIName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

const (
	caValidity   = 10 * 365 * 24 * time.Hour
	certValidity = 2 * 365 * 24 * time.Hour
)

// creds collects the files one IKE instance may have.
// trustedCA is a trusted CA of the PKI as PEM, for remote syslog (D319).
func (d *daemon) trustedCA(name string) ([]byte, error) {
	sn, err := d.pki.Load()
	if err != nil {
		return nil, err
	}
	a := sn.Anchor(name)
	if a == nil || a.Cert == nil {
		return nil, fmt.Errorf("no trusted CA %q", name)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.Cert.Raw}), nil
}

func (d *daemon) creds(inst vpnrender.Instance) (map[string][]byte, error) {
	out := map[string][]byte{}
	read := func(kind, name, path string, optional bool) error {
		b, err := os.ReadFile(path)
		if optional && errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		out[kind+"/"+filepath.Base(path)] = b
		return nil
	}
	for _, n := range inst.LocalCerts {
		if err := read(platform.CredCert, n, d.pki.CertPath(n), false); err != nil {
			return nil, err
		}
		if err := read(platform.CredKey, n, d.pki.KeyPath(n), false); err != nil {
			return nil, err
		}
	}
	for _, n := range inst.PeerCerts {
		if err := read(platform.CredCert, n, d.pki.CertPath(n), false); err != nil {
			return nil, err
		}
	}
	for _, n := range inst.CAs {
		if err := read(platform.CredCA, n, d.pki.AnchorPath(n), false); err != nil {
			return nil, err
		}
		crl := filepath.Join(d.pki.SwanctlDir, "x509crl", n+".crl")
		if err := read(platform.CredCRL, n, crl, true); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// checkPKI finds what a configuration asks of the PKI that the PKI cannot
// give.
func (d *daemon) checkPKI(c *config.Config) []string {
	sn, err := d.pki.Load()
	if err != nil {
		return []string{"PKI: " + err.Error()}
	}
	var out []string
	if c.Syslog.On() {
		for _, s := range c.Syslog.Servers {
			if n := s.TrustedCA; s.TransportOf() == config.SyslogTLS && n != "" && sn.Anchor(n) == nil {
				out = append(out, fmt.Sprintf("Syslog server %s: trusted CA %q is not in the PKI", s.Address, n))
			}
		}
	}
	if c.AdminAuth != nil && c.AdminAuth.LDAP != nil {
		if n := c.AdminAuth.LDAP.TrustedCA; n != "" && sn.Anchor(n) == nil {
			out = append(out, fmt.Sprintf("LDAP authentication: trusted CA %q is not in the PKI", n))
		}
	}
	for i := range c.VPNConnections {
		v := &c.VPNConnections[i]
		// A VPN Connection this gateway has no end of is not applied
		// here, and needs no certificate here (D165).
		if v.Unplaced() {
			continue
		}
		where := "VPN Connection " + v.Name + ": "
		if v.Auth.Local.Method == "certificate" && v.Auth.Local.Cert != "" {
			cert := sn.Cert(v.Auth.Local.Cert)
			switch {
			case cert == nil || cert.Cert == nil:
				out = append(out, where+fmt.Sprintf("certificate %q is not in the PKI", v.Auth.Local.Cert))
			case !cert.HasKey:
				out = append(out, where+fmt.Sprintf("certificate %q has no private key here, so this gateway cannot use it as its own", v.Auth.Local.Cert))
			default:
				// The ID the gateway announces must be in its certificate;
				// otherwise charon announces the certificate's subject
				// instead and the peer sees an ID nobody configured.
				id := v.LocalID.Value
				if id == "" {
					id = v.LocalAddress
				}
				if !pki.HasIdentity(cert.Cert, id) {
					names := append([]string{pki.DN(cert.Cert.RawSubject)}, pki.SANs(cert.Cert)...)
					out = append(out, where+fmt.Sprintf("the local ID %q is not in certificate %q; set local_id to one of: %s",
						id, v.Auth.Local.Cert, strings.Join(names, " | ")))
				}
				if d.now().After(cert.Cert.NotAfter) {
					out = append(out, where+fmt.Sprintf("certificate %q expired on %s", v.Auth.Local.Cert, cert.Cert.NotAfter.Format("2006-01-02")))
				}
			}
		}
		if v.Auth.Peer.Method == "certificate" {
			if n := v.Auth.Peer.CA; n != "" && sn.Anchor(n) == nil {
				out = append(out, where+fmt.Sprintf("trusted CA %q is not in the PKI", n))
			}
			if n := v.Auth.Peer.Cert; n != "" {
				if cert := sn.Cert(n); cert == nil || cert.Cert == nil {
					out = append(out, where+fmt.Sprintf("peer certificate %q is not in the PKI", n))
				}
			}
		}
	}
	return out
}

// deletePKI removes a certificate, a CA of this gateway or a trusted CA
// (D262). Nothing that a VPN Connection names is removed, in the running
// configuration or in the candidate, on this gateway or on another member
// of the cluster (the PKI is the same on all).
func (d *daemon) deletePKI(kind, name string) error {
	sn, err := d.pki.Load()
	if err != nil {
		return err
	}
	inUse := func(trustedCA bool) error {
		for _, from := range []struct {
			what string
			get  func() (*config.Config, error)
		}{{"", d.store.Running}, {" in the candidate", d.store.Candidate}} {
			c, err := from.get()
			if err != nil {
				return err
			}
			if users := c.CertificateUsers(name, trustedCA); len(users) > 0 {
				return fmt.Errorf("%s is in use by VPN Connection %s%s", name, strings.Join(users, ", "), from.what)
			}
		}
		return nil
	}
	switch kind {
	case control.PKIKindCert, control.PKIKindPeer:
		if sn.Cert(name) == nil {
			return fmt.Errorf("there is no certificate %s", name)
		}
		if err := inUse(false); err != nil {
			return err
		}
		_, err = d.pki.DeleteCert(name)
	case control.PKIKindCA:
		ca := sn.CA(name)
		if ca == nil {
			return fmt.Errorf("there is no CA %s on this gateway", name)
		}
		// A CA that is gone can revoke nothing it issued.
		var issued []string
		for _, c := range sn.Certs {
			if c.IssuedBy == name {
				issued = append(issued, c.Name)
			}
		}
		if len(issued) > 0 {
			return fmt.Errorf("%s issued %s, still on this gateway; delete those first", name, strings.Join(issued, ", "))
		}
		// Its trusted copy goes with it.
		if err := inUse(true); err != nil {
			return err
		}
		_, err = d.pki.DeleteCA(name)
	case control.PKIKindTrusted:
		a := sn.Anchor(name)
		if a == nil {
			return fmt.Errorf("there is no trusted CA %s", name)
		}
		if a.OurCA {
			return fmt.Errorf("%s is a CA of this gateway; delete it under Certificate Authorities", name)
		}
		if err := inUse(true); err != nil {
			return err
		}
		_, err = d.pki.DeleteAnchor(name)
	default:
		return fmt.Errorf("say what %s is: a certificate, a CA or a trusted CA", name)
	}
	return err
}

func (d *daemon) now() time.Time { return time.Now() }

// reloadCreds applies the running configuration again when it uses
// certificates, so that a change of the PKI (a revocation) reaches the IKE
// daemons without a commit, as when the other member's PKI arrives.
func (d *daemon) reloadCreds() error {
	if d.store == nil {
		return nil
	}
	running, err := d.store.Running()
	if err != nil || running == nil || !usesCertificates(running) {
		return nil
	}
	st, err := localstate.Load(d.lx.StateDir)
	if err == nil {
		_, err = d.apply(running, st)
	}
	if err != nil {
		return fmt.Errorf("revoked, but the VPN Connections could not be loaded again: %v", err)
	}
	return nil
}

func (d *daemon) handlePKI(req control.Request) control.Response {
	if req.Sub != control.PKIList && !rePKIName.MatchString(req.Name) {
		return fail("the name may hold letters, digits, dot, dash and underscore")
	}
	// The CA to issue from is a name as well: one that is a path would
	// reach outside the store (D293).
	if req.CA != "" && !rePKIName.MatchString(req.CA) {
		return fail("the CA's name may hold letters, digits, dot, dash and underscore")
	}
	done := func(text string, err error) control.Response {
		if err != nil {
			return fail("%v", err)
		}
		return control.Response{OK: true, Text: text}
	}
	switch req.Sub {
	case control.PKIList:
		sn, err := d.pki.Load()
		if err != nil {
			return fail("%v", err)
		}
		var b strings.Builder
		var items []control.PKIItem
		line := func(kind, name string, info pki.Info, extra string) {
			fmt.Fprintf(&b, "%-12s %-20s %-34s until %s  %s\n", kind, name, info.Subject, info.NotAfter.Format("2006-01-02"), extra)
		}
		item := func(kind, name string, info pki.Info) *control.PKIItem {
			items = append(items, control.PKIItem{Kind: kind, Name: name, Subject: info.Subject, NotAfter: info.NotAfter.Format("2006-01-02")})
			return &items[len(items)-1]
		}
		for _, ca := range sn.CAs {
			if ca.Cert != nil {
				line("CA", ca.Name, ca.Info, fmt.Sprintf("%d issued", len(ca.Index.Issued)))
				for _, i := range ca.Index.Issued {
					what := "this gateway's"
					if i.Signed {
						what = "signed for a peer"
					}
					state := ""
					if i.Revoked {
						state = "  REVOKED"
					}
					fmt.Fprintf(&b, "  issued %-6s %-20s %-34s until %s  %s%s\n", i.Serial, i.Name, i.Subject, i.NotAfter.Format("2006-01-02"), what, state)
				}
				it := item(control.PKIKindCA, ca.Name, ca.Info)
				it.Issued = len(ca.Index.Issued)
				for _, i := range ca.Index.Issued {
					it.Certs = append(it.Certs, control.PKIIssued{Serial: i.Serial, Name: i.Name, Subject: i.Subject,
						NotAfter: i.NotAfter.Format("2006-01-02"), Signed: i.Signed, Revoked: i.Revoked})
				}
			}
		}
		for _, a := range sn.Anchors {
			extra := ""
			if a.CRL != nil {
				extra = "CRL until " + a.CRL.NextUpdate.Format("2006-01-02")
			}
			line("trusted CA", a.Name, a.Info, extra)
			it := item(control.PKIKindTrusted, a.Name, a.Info)
			if a.CRL != nil {
				it.CRLUntil = a.CRL.NextUpdate.Format("2006-01-02")
			}
		}
		for _, c := range sn.Certs {
			if c.Cert == nil {
				continue
			}
			kind, extra := "peer cert", strings.Join(pki.SANs(c.Cert), ", ")
			if c.HasKey {
				kind = "certificate"
			}
			line(kind, c.Name, c.Info, extra)
			k := control.PKIKindPeer
			if c.HasKey {
				k = control.PKIKindCert
			}
			item(k, c.Name, c.Info).Names = pki.SANs(c.Cert)
		}
		sort.Strings(sn.Errors)
		for _, e := range sn.Errors {
			fmt.Fprintf(&b, "unreadable: %s\n", e)
		}
		if b.Len() == 0 {
			b.WriteString("The PKI is empty.\n")
		}
		return control.Response{OK: true, Text: b.String(), PKI: items}

	case control.PKICACreate:
		cn := req.CN
		if cn == "" {
			cn = req.Name
		}
		// Trusted: certificates this CA issues are accepted from peers.
		_, err := d.pki.CreateRootCA(req.Name, pki.CAOptions{
			Subject: pki.Subject{CN: cn}, KeyType: pki.ECDSAP384, Validity: caValidity, PathLen: 0}, true)
		return done("", err)

	case control.PKIIssue:
		cn := req.CN
		if cn == "" {
			cn = req.Name
		}
		_, err := d.pki.Issue(req.Name, req.CA, pki.IssueOptions{
			Subject: pki.Subject{CN: cn}, SANs: req.SANs, KeyType: pki.ECDSAP256, Validity: certValidity})
		return done("", err)

	case control.PKISign:
		if req.CA == "" {
			return fail("say which CA of this gateway signs the request")
		}
		cert, err := d.pki.SignRequest(req.CA, req.Name, []byte(req.PEM), pki.IssueOptions{SANs: req.SANs, Validity: certValidity})
		if err != nil {
			return fail("%v", err)
		}
		return done(string(pki.CertPEM(cert)), nil)

	case control.PKIRevoke:
		if req.CA == "" {
			return fail("say which CA of this gateway issued the certificate")
		}
		// The reason is left "unspecified" (RFC 5280, 0).
		if _, err := d.pki.Revoke(req.CA, req.Name, 0); err != nil {
			return fail("%v", err)
		}
		// The revocation list reaches the IKE daemons at once, as at a
		// commit: a peer with that certificate is refused from now on.
		return done("", d.reloadCreds())

	case control.PKIImportCert:
		_, err := d.pki.ImportCertKey(req.Name, []byte(req.PEM), []byte(req.KeyPEM), "", false)
		return done("", err)

	case control.PKIImportPeer:
		_, err := d.pki.ImportPeerCert(req.Name, []byte(req.PEM))
		return done("", err)

	case control.PKIImportTrust:
		_, err := d.pki.ImportAnchor(req.Name, []byte(req.PEM))
		return done("", err)

	case control.PKIImportCRL:
		_, err := d.pki.ImportCRL(req.Name, []byte(req.PEM))
		return done("", err)

	case control.PKIDelete:
		return done("", d.deletePKI(req.Which, req.Name))

	case control.PKIShow:
		if req.CA != "" {
			b, err := d.pki.IssuedPEM(req.CA, req.Name)
			return done(string(b), err)
		}
		// A certificate of this gateway or of a peer, a CA of this gateway,
		// or a CA that was imported to be trusted, which is kept apart.
		b, err := d.pki.Export(req.Name, pkistore.ExportCert, "")
		if err != nil {
			if t, terr := d.pki.ExportFrom(pkistore.SrcAnchor, req.Name, pkistore.ExportCert, ""); terr == nil {
				b, err = t, nil
			}
		}
		return done(string(b), err)
	}
	return fail("unknown PKI operation %q", req.Sub)
}
