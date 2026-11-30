// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"crypto/x509"
	"fmt"
	"sort"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/pkistore"
)

// expiryWarn is how long before its date an expiry is warned of (D317).
const expiryWarn = 30 * 24 * time.Hour

// Kinds of the gateway's own certificates. Its gateway and web
// certificates are its own on each member; the cluster CA is shared.
const (
	kindGatewayCert = "gateway certificate"
	kindWebCert     = "web certificate"
	kindClusterCA   = "cluster CA"
)

// expiryOf lists what expires within expiryWarn of now, or has expired,
// soonest first: the PKI's certificates, CAs, trusted CAs and their CRLs,
// and the gateway's own certificates. Either of id and web may be nil.
func expiryOf(sn *pkistore.Snapshot, id *identity.Loaded, web *x509.Certificate, now time.Time) []control.Expiry {
	var out []control.Expiry
	add := func(kind, name string, at time.Time) {
		if !at.IsZero() && at.Before(now.Add(expiryWarn)) {
			out = append(out, control.Expiry{Kind: kind, Name: name, At: at, Expired: !at.After(now)})
		}
	}
	if sn != nil {
		for _, it := range sn.Expiring(now, expiryWarn) {
			add(it.Kind, it.Name, it.At)
		}
	}
	if id != nil {
		if id.Gateway != nil {
			add(kindGatewayCert, "", id.Gateway.NotAfter)
		}
		if id.CA != nil {
			add(kindClusterCA, "", id.CA.NotAfter)
		}
	}
	if web != nil {
		add(kindWebCert, "", web.NotAfter)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

// expiries is expiryOf for this gateway as it is now.
func (d *daemon) expiries(now time.Time) []control.Expiry {
	sn, _ := d.pki.Load()
	id, _ := identity.Load(d.lx.StateDir)
	web, _ := identity.WebCert(d.lx.StateDir)
	return expiryOf(sn, id, web, now)
}

// memberOwn reports whether an expiry is of a member's own certificate,
// which differs between members; the rest is shared by the cluster.
func memberOwn(e control.Expiry) bool {
	return e.Kind == kindGatewayCert || e.Kind == kindWebCert
}

// expiryText is the end of "vgw show status": what expires, in words.
func expiryText(list []control.Expiry, now time.Time) string {
	if len(list) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\nExpiring:\n")
	for _, e := range list {
		what := e.Kind
		if e.Name != "" {
			what += " " + e.Name
		}
		if e.Member != "" {
			what += " of " + e.Member
		}
		if e.Expired {
			fmt.Fprintf(&b, "  %s: expired on %s\n", what, e.At.Format("2006-01-02"))
		} else {
			fmt.Fprintf(&b, "  %s: expires on %s, in %d day(s)\n", what, e.At.Format("2006-01-02"), int(e.At.Sub(now).Hours()/24))
		}
	}
	return b.String()
}
