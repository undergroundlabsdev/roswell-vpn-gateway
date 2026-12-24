// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"crypto"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/pkistore"
	"roswell-vpn-gateway/internal/plain"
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
		return nil, fmt.Errorf("there is no trusted CA %q", name)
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

// certKey is the public key of a certificate of the PKI, for the
// renderer (D346); nil when there is none.
func (d *daemon) certKey(name string) crypto.PublicKey {
	if !pkistore.SafeName(name) {
		return nil
	}
	b, err := os.ReadFile(d.pki.CertPath(name))
	if err != nil {
		return nil
	}
	certs, err := pki.ParseCerts(b)
	if err != nil || len(certs) == 0 {
		return nil
	}
	return certs[0].PublicKey
}

// checkMLDSAPeer finds what makes a VPN Connection whose own certificate
// is ML-DSA unable to accept its peer (D346): the peer must sign with
// ML-DSA too, and with ML-DSA-87 under a CNSA 2.0 profile, every signature
// of its chain included, so a trusted CA or a pinned certificate of
// another kind would never let a peer in.
func checkMLDSAPeer(sn *pkistore.Snapshot, c *config.Config, v *config.VPNConnection) []string {
	own := sn.Cert(v.Auth.Local.Cert)
	if v.Auth.Local.Method != "certificate" || own == nil || own.Cert == nil || pki.MLDSALevel(own.Cert.PublicKey) == 0 {
		return nil
	}
	where := "VPN Connection " + v.Name + ": "
	if v.Auth.Peer.Method != "certificate" {
		// Both ends authenticate the same way, which the configuration's
		// own check says.
		return nil
	}
	cnsa2 := c.IKE(v.IKEProfile).CNSA2()
	need, words := 44, "ML-DSA"
	if cnsa2 {
		need, words = 87, "ML-DSA-87 (IKE Crypto Profile "+v.IKEProfile+" is a CNSA 2.0 profile)"
	}
	var out []string
	check := func(what string, pub crypto.PublicKey) {
		if l := pki.MLDSALevel(pub); l < need {
			out = append(out, where+fmt.Sprintf("its own certificate is ML-DSA, thus the peer must sign with %s. But %s has an %s key, thus the gateway will accept no peer that it signed", words, what, pki.PublicKeyType(pub)))
		}
	}
	if a := sn.Anchor(v.Auth.Peer.CA); a != nil && a.Cert != nil {
		check(fmt.Sprintf("trusted CA %q", v.Auth.Peer.CA), a.Cert.PublicKey)
	}
	if p := sn.Cert(v.Auth.Peer.Cert); p != nil && p.Cert != nil {
		check(fmt.Sprintf("peer certificate %q", v.Auth.Peer.Cert), p.Cert.PublicKey)
	}
	return out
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
	out = append(out, alertsPKIProblems(c, sn)...)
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
				out = append(out, where+fmt.Sprintf("certificate %q has no private key here, thus this gateway cannot use it as its own", v.Auth.Local.Cert))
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
					out = append(out, where+fmt.Sprintf("the local ID %q is not in certificate %q. Set local_id to one of these: %s",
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
		// An IKE_AUTH message with an ML-DSA-87 certificate is about 12 KB:
		// it crosses the network only in IKE fragments (D345).
		if usesMLDSA(sn, v) && !fragments(c, v.IKEProfile) {
			out = append(out, where+fmt.Sprintf("its ML-DSA certificates make IKE messages of about 12 KB. These messages must be fragmented. Turn on Fragmentation in IKE Crypto Profile %s", v.IKEProfile))
		}
		out = append(out, checkMLDSAPeer(sn, c, v)...)
	}
	out = append(out, d.checkWeb(sn, c)...)
	return out
}

// usesMLDSA reports whether a VPN Connection authenticates with ML-DSA
// certificates: its own, the peer's, or the CA it trusts for the peer.
func usesMLDSA(sn *pkistore.Snapshot, v *config.VPNConnection) bool {
	if v.Auth.Local.Method == "certificate" {
		if c := sn.Cert(v.Auth.Local.Cert); c != nil && c.Cert != nil && pki.IsMLDSA(c.Cert) {
			return true
		}
	}
	if v.Auth.Peer.Method == "certificate" {
		if a := sn.Anchor(v.Auth.Peer.CA); a != nil && a.Cert != nil && pki.IsMLDSA(a.Cert) {
			return true
		}
		if c := sn.Cert(v.Auth.Peer.Cert); c != nil && c.Cert != nil && pki.IsMLDSA(c.Cert) {
			return true
		}
	}
	return false
}

// fragments reports whether an IKE Crypto Profile has IKE fragmentation
// on; every built-in one has.
func fragments(c *config.Config, profile string) bool {
	for i := range c.IKEProfiles {
		if c.IKEProfiles[i].Name == profile {
			return c.IKEProfiles[i].Fragmentation
		}
	}
	return true
}

// deletePKI removes a certificate, a CA of this gateway or a trusted CA
// (D262). Nothing that a VPN Connection, LDAP authentication or remote
// syslog names is removed, in the running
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
			var users []string
			if vpns := c.CertificateUsers(name, trustedCA); len(vpns) > 0 {
				users = append(users, "VPN Connection "+strings.Join(vpns, ", "))
			}
			if trustedCA {
				users = append(users, c.TrustedCAUsers(name)...)
			}
			if len(users) > 0 {
				return fmt.Errorf("%s is in use by %s%s", name, strings.Join(users, ", and by "), from.what)
			}
			// A certificate of a web interface stays while it is chosen (D346).
			if users := c.WebUsers(name); !trustedCA && len(users) > 0 {
				return fmt.Errorf("%s is in use by %s%s. Select a different certificate under Management, Web Certificate", name, strings.Join(users, ", "), from.what)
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
			return fmt.Errorf("%s issued %s, which are still on this gateway. Delete them first", name, strings.Join(issued, ", "))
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
			return fmt.Errorf("%s is a CA of this gateway. Delete it under Certificate Authorities", name)
		}
		if err := inUse(true); err != nil {
			return err
		}
		_, err = d.pki.DeleteAnchor(name)
	default:
		return fmt.Errorf("give the type of %s: a certificate, a CA or a trusted CA", name)
	}
	return err
}

// superusersCA says why whoever asks may not sign or issue with a CA of
// the gateway, or "" (D361). The CA that vouches for the LDAP servers
// decides who is an admin, and with what role: a certificate of it with a
// server's name lets its holder answer as the directory. Only a superuser
// chooses that CA (D293), so only a superuser signs with it, or with one
// below it. Root on the gateway ("vgw") may.
func (d *daemon) superusersCA(req control.Request) string {
	if req.Root || req.Role == "superuser" || d.store == nil {
		return ""
	}
	sn, err := d.pki.Load()
	if err != nil {
		return err.Error()
	}
	ca := sn.CA(req.CA)
	if ca == nil || ca.Cert == nil {
		return "" // the signing itself says that there is none
	}
	for _, get := range []func() (*config.Config, error){d.store.Running, d.store.Candidate} {
		c, err := get()
		if err != nil {
			return "the gateway could not read which CA LDAP authentication trusts: " + err.Error()
		}
		for _, view := range c.EveryView() {
			if view.AdminAuth == nil || view.AdminAuth.LDAP == nil {
				continue
			}
			if a := sn.Anchor(view.AdminAuth.LDAP.TrustedCA); a != nil && a.Cert != nil && sn.Below(ca.Cert, a.Cert) {
				return fmt.Sprintf("CA %s is the trusted CA of the LDAP authentication servers, and these servers tell who is an admin. Only a superuser can sign or issue certificates with this CA", req.CA)
			}
		}
	}
	return ""
}

func (d *daemon) now() time.Time { return time.Now() }

// keyTypeHelp says which key types there are, for one that is not (D345).
func keyTypeHelp(asked string) string {
	var names []string
	for _, k := range pki.Offered {
		names = append(names, string(k))
	}
	return fmt.Sprintf("there is no key type %q. Select %s", asked, strings.Join(names, ", "))
}

// reloadCreds applies the running configuration again when it uses
// certificates, so that a change of the PKI (a revocation, a CRL signed
// again) reaches the IKE daemons without a commit, as when the other
// member's PKI arrives. A daemon is loaded again, not restarted: its
// tunnels stay up.
func (d *daemon) reloadCreds() error {
	if d.store == nil {
		return nil
	}
	// The web interface's certificates are of the PKI too (D346).
	d.refreshWeb(nil)
	running, err := d.store.Running()
	if err != nil || running == nil || !usesCertificates(running) {
		return nil
	}
	st, err := localstate.Load(d.lx.StateDir)
	if err == nil {
		_, err = d.apply(running, st)
	}
	if err != nil {
		return fmt.Errorf("the VPN Connections could not be loaded again: %v", err)
	}
	return nil
}

func (d *daemon) handlePKI(req control.Request) control.Response {
	switch req.Sub {
	case control.PKIList:
	case control.PKICACreate, control.PKIIssue, control.PKISign, control.PKIImportCert, control.PKIImportPeer, control.PKIImportTrust:
		// The name of something new: one rule for all of them (D362).
		if err := pkistore.CheckName(req.Name); err != nil {
			return fail("%v", err)
		}
	default:
		// The name, or serial number, of something that is there. A CA of an
		// imported chain has a name made here, longer than one may choose; a
		// name that is a path would reach outside the store (D293).
		if !pkistore.SafeName(req.Name) {
			return fail("there is nothing named %q in the PKI", req.Name)
		}
	}
	if req.CA != "" && !pkistore.SafeName(req.CA) {
		return fail("there is no CA %q on this gateway", req.CA)
	}
	// What is put into a certificate here is shown in lists, pages and logs
	// later (D363).
	for _, s := range append([]string{req.CN}, req.SANs...) {
		if !plain.Is(s) {
			return fail("the name %q has characters that a name cannot have, such as a line end", s)
		}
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
			items = append(items, control.PKIItem{Kind: kind, Name: name, Subject: info.Subject, NotAfter: info.NotAfter.Format("2006-01-02"), KeyType: info.KeyType})
			return &items[len(items)-1]
		}
		for _, ca := range sn.CAs {
			if ca.Cert != nil {
				extra := fmt.Sprintf("%s, %d issued", pki.KeyText(ca.Info.KeyType), len(ca.Index.Issued))
				if ca.CRL != nil {
					extra += ", CRL until " + ca.CRL.NextUpdate.Format("2006-01-02")
				}
				line("CA", ca.Name, ca.Info, extra)
				for n, i := range ca.Index.Issued {
					i.Subject, i.Name = plain.Line(i.Subject), plain.Line(i.Name)
					ca.Index.Issued[n] = i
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
				if ca.CRL != nil {
					it.CRLUntil = ca.CRL.NextUpdate.Format("2006-01-02")
				}
				for _, i := range ca.Index.Issued {
					it.Certs = append(it.Certs, control.PKIIssued{Serial: i.Serial, Name: i.Name, Subject: i.Subject,
						NotAfter: i.NotAfter.Format("2006-01-02"), Signed: i.Signed, Revoked: i.Revoked})
				}
			}
		}
		for _, a := range sn.Anchors {
			extra := pki.KeyText(a.Info.KeyType)
			if a.CRL != nil {
				extra += ", CRL until " + a.CRL.NextUpdate.Format("2006-01-02")
			}
			line("trusted CA", a.Name, a.Info, extra)
			it := item(control.PKIKindTrusted, a.Name, a.Info)
			it.Own = a.OurCA
			if a.CRL != nil {
				it.CRLUntil = a.CRL.NextUpdate.Format("2006-01-02")
			}
		}
		for _, c := range sn.Certs {
			if c.Cert == nil {
				continue
			}
			kind, extra := "peer cert", strings.Join(append([]string{pki.KeyText(c.Info.KeyType)}, pki.SANs(c.Cert)...), ", ")
			if c.HasKey {
				kind = "certificate"
			}
			line(kind, c.Name, c.Info, extra)
			k := control.PKIKindPeer
			if c.HasKey {
				k = control.PKIKindCert
			}
			it := item(k, c.Name, c.Info)
			it.Names = pki.SANs(c.Cert)
			if c.HasKey {
				// For where the web interface's certificate is chosen (D346).
				it.WebWarning = webWarning(sn, c.Cert)
			}
		}
		// Which certificates serve the web interfaces (D346).
		if d.store == nil {
			// Only in tests: a PKI without a configuration.
		} else if running, err := d.store.Running(); err == nil && running != nil {
			text, used := webText(sn, running.WebOfEvery())
			b.WriteString(text)
			for i := range items {
				if items[i].Kind == control.PKIKindCert {
					items[i].Web = used[items[i].Name]
				}
			}
		}
		sort.Strings(sn.Errors)
		for _, e := range sn.Errors {
			fmt.Fprintf(&b, "unreadable: %s\n", plain.Line(fmt.Sprint(e)))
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
		// ECDSA P-384 unless another is asked for (D345).
		kt := pki.ECDSAP384
		if req.KeyType != "" {
			if kt = pki.KeyType(req.KeyType); !pki.IsOffered(kt) {
				return fail("%s", keyTypeHelp(req.KeyType))
			}
		}
		// Trusted: certificates this CA issues are accepted from peers.
		_, err := d.pki.CreateRootCA(req.Name, pki.CAOptions{
			Subject: pki.Subject{CN: cn}, KeyType: kt, Validity: caValidity, PathLen: 0}, true)
		return done("", err)

	case control.PKIIssue:
		cn := req.CN
		if cn == "" {
			cn = req.Name
		}
		// Of the CA's kind unless another is asked for: ECDSA P-256 from
		// a classical CA, ML-DSA-87 from an ML-DSA one of any level (D345).
		kt := pki.KeyType(req.KeyType)
		if kt != "" && !pki.IsOffered(kt) {
			return fail("%s", keyTypeHelp(req.KeyType))
		}
		if why := d.superusersCA(req); why != "" {
			return fail("%s", why)
		}
		if why := d.superusersName(req); why != "" {
			return fail("%s", why)
		}
		_, err := d.pki.Issue(req.Name, req.CA, pki.IssueOptions{
			Subject: pki.Subject{CN: cn}, SANs: req.SANs, KeyType: kt, Validity: certValidity})
		return done("", err)

	case control.PKISign:
		if req.CA == "" {
			return fail("give the CA of this gateway that signs the request")
		}
		if why := d.superusersCA(req); why != "" {
			return fail("%s", why)
		}
		if why := d.superusersName(req); why != "" {
			return fail("%s", why)
		}
		cert, err := d.pki.SignRequest(req.CA, req.Name, []byte(req.PEM), pki.IssueOptions{SANs: req.SANs, Validity: certValidity})
		if err != nil {
			return fail("%v", err)
		}
		return done(string(pki.CertPEM(cert)), nil)

	case control.PKIRevoke:
		if req.CA == "" {
			return fail("give the CA of this gateway that issued the certificate")
		}
		was := d.revoked()
		// Asked for again, a revocation closes what is still up.
		delete(was[req.CA], strings.ToUpper(req.Name))
		// The reason is left "unspecified" (RFC 5280, 0).
		if _, err := d.pki.Revoke(req.CA, req.Name, 0); err != nil {
			return fail("%v", err)
		}
		// The revocation list reaches the IKE daemons at once, as at a
		// commit: a peer with that certificate is refused from now on.
		err := d.reloadCreds()
		// A tunnel that is up never looks at the list again: it is closed.
		report := d.closeRevoked(was)
		if err != nil {
			return control.Response{Error: fmt.Sprintf("revoked, but %v", err), Report: report}
		}
		return control.Response{OK: true, Report: report}

	case control.PKIRenewCRL:
		// The CA's revocation list signed again now, as vgwd does before
		// it expires (D342).
		sn, err := d.pki.Load()
		if err != nil {
			return fail("%v", err)
		}
		if sn.CA(req.Name) == nil {
			return fail("there is no CA %s on this gateway", req.Name)
		}
		eff, err := d.pki.GenerateCRL(req.Name)
		if err != nil {
			return fail("%v", err)
		}
		text := ""
		for _, e := range eff {
			if crl, err := pki.ParseCRL(e.Data); e.Kind == "crl" && err == nil {
				text = fmt.Sprintf("Revocation list of CA %s signed again: number %s, valid until %s.\n", req.Name, crl.Number, crl.NextUpdate.Format("2006-01-02"))
			}
		}
		if err := d.reloadCreds(); err != nil {
			return fail("signed again, but %v", err)
		}
		return done(text, nil)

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
		was := d.revoked()
		if _, err := d.pki.ImportCRL(req.Name, []byte(req.PEM)); err != nil {
			return fail("%v", err)
		}
		// It reaches the IKE daemons at once, as one signed here does
		// (D359): a peer with a certificate on it is refused from now on.
		err := d.reloadCreds()
		report := d.closeRevoked(was)
		if err != nil {
			return control.Response{Error: fmt.Sprintf("imported, but %v", err), Report: report}
		}
		return control.Response{OK: true, Report: report}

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
