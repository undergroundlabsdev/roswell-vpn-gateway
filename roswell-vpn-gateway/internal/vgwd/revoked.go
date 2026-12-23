// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"crypto/x509"
	"fmt"
	"log"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/pkistore"
	"roswell-vpn-gateway/internal/platform"
)

// A revocation ends the tunnels that are up too (D361). An IKE SA proves
// its certificate when it begins; IKEv2 rekeys it for as long as the peer
// likes without asking for the certificate again (RFC 7296 §2.8). So when
// a revocation list has new entries, the IKE SAs they may be about are
// closed: a peer that is still accepted comes back at once, one that is
// not stays out.
//
// The IKE daemon does not say which certificate a peer showed, only the
// identity it proved, which is one of that certificate's names. For a CA
// of the gateway, which knows every certificate it issued, an IKE SA stays
// when its identity is in a certificate that is not revoked and in none
// that is. Anybody else's CA lists serial numbers alone: the IKE SAs of
// every VPN Connection that trusts it are closed, and the answer says why.

// revoked returns the serial numbers (hexadecimal, upper case) on the
// revocation list of each trusted CA, by its name.
func (d *daemon) revoked() map[string]map[string]bool {
	sn, err := d.pki.Load()
	if err != nil {
		return map[string]map[string]bool{}
	}
	return revokedOf(sn)
}

func revokedOf(sn *pkistore.Snapshot) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, a := range sn.Anchors {
		out[a.Name] = map[string]bool{}
		if a.CRL != nil {
			for _, e := range a.CRL.RevokedCertificateEntries {
				out[a.Name][fmt.Sprintf("%X", e.SerialNumber)] = true
			}
		}
	}
	return out
}

// newlyRevoked is what a CA revoked since.
type newlyRevoked struct {
	name    string
	ca      *x509.Certificate
	serials map[string]bool
	// For a CA of the gateway: the certificates it issued, those revoked
	// now or before and those that are not. known is false when one of the
	// newly revoked is kept nowhere, so that its names cannot be told.
	known     bool
	bad, good []*x509.Certificate
}

func (d *daemon) newlyRevoked(sn *pkistore.Snapshot, was map[string]map[string]bool) []newlyRevoked {
	var out []newlyRevoked
	for name, now := range revokedOf(sn) {
		n := newlyRevoked{name: name, ca: sn.Anchor(name).Cert, serials: map[string]bool{}}
		for s := range now {
			if !was[name][s] {
				n.serials[s] = true
			}
		}
		if len(n.serials) == 0 {
			continue
		}
		if ca := sn.CA(name); ca != nil && sn.Anchor(name).OurCA {
			n.known = true
			for _, i := range ca.Index.Issued {
				c := d.issued(sn, name, i.Serial)
				switch {
				case c == nil:
					n.known = n.known && !n.serials[strings.ToUpper(i.Serial)]
				case i.Revoked:
					n.bad = append(n.bad, c)
				default:
					n.good = append(n.good, c)
				}
			}
		}
		out = append(out, n)
	}
	return out
}

// issued finds a certificate that a CA of the gateway issued: signed from
// a request, or the gateway's own. nil when it is kept nowhere any more.
func (d *daemon) issued(sn *pkistore.Snapshot, ca, serial string) *x509.Certificate {
	if b, err := d.pki.IssuedPEM(ca, serial); err == nil {
		if certs, err := pki.ParseCerts(b); err == nil && len(certs) > 0 {
			return certs[0]
		}
	}
	for _, c := range sn.Certs {
		if c.Cert != nil && c.IssuedBy == ca && strings.EqualFold(fmt.Sprintf("%X", c.Cert.SerialNumber), serial) {
			return c.Cert
		}
	}
	return nil
}

// why says why an IKE SA of a VPN Connection is closed, or "".
func (n *newlyRevoked) why(sn *pkistore.Snapshot, v *config.VPNConnection, sa platform.IKESA) string {
	if v.Auth.Peer.Method != "certificate" {
		return ""
	}
	// A VPN Connection that names the peer's certificate accepts no other.
	if v.Auth.Peer.Cert != "" {
		if n.names(sn, v) {
			return "its peer's certificate is revoked"
		}
		return ""
	}
	if a := sn.Anchor(v.Auth.Peer.CA); a == nil || a.Cert == nil || !a.Cert.Equal(n.ca) {
		return ""
	}
	has := func(certs []*x509.Certificate) bool {
		for _, c := range certs {
			if sa.RemoteID != "" && pki.HasIdentity(c, sa.RemoteID) {
				return true
			}
		}
		return false
	}
	switch {
	case has(n.bad):
		return "a certificate of its peer's is revoked"
	case n.known && has(n.good):
		return ""
	}
	return "CA " + n.name + " revoked a certificate, and the gateway cannot tell which certificate this peer showed. If the peer is still accepted, it connects again"
}

// names reports whether a VPN Connection names a certificate that is now
// revoked as its peer's.
func (n *newlyRevoked) names(sn *pkistore.Snapshot, v *config.VPNConnection) bool {
	c := sn.Cert(v.Auth.Peer.Cert)
	return c != nil && c.Cert != nil && n.serials[fmt.Sprintf("%X", c.Cert.SerialNumber)] && c.Cert.CheckSignatureFrom(n.ca) == nil
}

// closeRevoked closes, after the IKE daemons have the present revocation
// lists, the IKE SAs of peers whose certificate is on one now and was not
// in was. Other tunnels are not touched. It returns what it did, in words.
func (d *daemon) closeRevoked(was map[string]map[string]bool) []string {
	if d.store == nil {
		return nil
	}
	running, err := d.store.Running()
	if err != nil || running == nil {
		return nil
	}
	sn, err := d.pki.Load()
	if err != nil {
		return nil
	}
	news := d.newlyRevoked(sn, was)
	if len(news) == 0 {
		return nil
	}
	var out []string
	say := func(format string, a ...any) {
		line := fmt.Sprintf(format, a...)
		log.Print(line)
		out = append(out, line)
	}
	d.eng.CloseVPN(d.ctx, running, func(v *config.VPNConnection, sa platform.IKESA) string {
		for i := range news {
			if why := news[i].why(sn, v, sa); why != "" {
				return why
			}
		}
		return ""
	}, say)
	for i := range running.VPNConnections {
		v := &running.VPNConnections[i]
		for j := range news {
			if v.Auth.Peer.Method == "certificate" && v.Auth.Peer.Cert != "" && news[j].names(sn, v) {
				say("VPN Connection %s names this certificate (%s) as the certificate of its peer. The VPN Connection accepts the certificate, also when it is revoked, until you change or disable the VPN Connection", v.Name, v.Auth.Peer.Cert)
			}
		}
	}
	return out
}
