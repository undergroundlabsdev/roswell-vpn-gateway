// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"crypto/x509"
	"reflect"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/pkistore"
)

// The gateway's own certificates join what the PKI lists; what has
// expired says so; a gateway with no identity yet lists the PKI alone.
func TestExpiryOf(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	cert := func(at time.Time) *x509.Certificate { return &x509.Certificate{NotAfter: at} }
	sn := &pkistore.Snapshot{Certs: []pkistore.Cert{{Name: "peer", Cert: cert(now.Add(3 * day))}}}
	id := &identity.Loaded{Gateway: cert(now.Add(20 * day)), CA: cert(now.Add(3000 * day))}
	got := expiryOf(sn, id, cert(now.Add(-day)), now)
	want := []control.Expiry{
		{Kind: "web certificate", At: now.Add(-day), Expired: true},
		{Kind: "certificate", Name: "peer", At: now.Add(3 * day)},
		{Kind: "gateway certificate", At: now.Add(20 * day)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%+v\nwant\n%+v", got, want)
	}
	if got := expiryOf(sn, nil, nil, now); len(got) != 1 || got[0].Name != "peer" {
		t.Errorf("with no identity: %+v", got)
	}
}

// "vgw show status" ends with what expires, in words.
func TestExpiryText(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	got := expiryText([]control.Expiry{
		{Kind: "web certificate", At: now.Add(-24 * time.Hour), Expired: true},
		{Kind: "CRL of trusted CA", Name: "peer-ca", At: now.Add(5 * 24 * time.Hour)},
	}, now)
	want := "\nExpiring:\n  web certificate: expired on 2026-11-29\n  CRL of trusted CA peer-ca: expires on 2026-12-05, in 5 day(s)\n"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if expiryText(nil, now) != "" {
		t.Error("nothing expiring still prints a heading")
	}
}
