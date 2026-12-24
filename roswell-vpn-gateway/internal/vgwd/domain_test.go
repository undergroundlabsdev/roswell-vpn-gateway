// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// The full name that a domain set in the configuration makes (D376) is a
// name of the web interface, also in the candidate, before a commit gives
// it to /etc/hosts: only a superuser gets a certificate for it (D363).
func TestTheFullNameOfADomainIsForSuperusers(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, _ := crlDaemon(t, &at)
	const text = `schema_version: 2
gateways:
  - uuid: 11111111-1111-4111-8111-111111111111
    name: gw1
    management: {hostname: gw1, domain: vpn.example}
  - uuid: 22222222-2222-4222-8222-222222222222
    name: gw2
    management: {hostname: gw2, addresses: [172.30.10.12/24]}
`
	c, err := config.ParseFor([]byte(text), "11111111-1111-4111-8111-111111111111", "gw1")
	if err != nil {
		t.Fatal(err)
	}
	d.store.SetGateway("11111111-1111-4111-8111-111111111111", "gw1")
	if err := d.store.Promote(c, at, "test"); err != nil {
		t.Fatal(err)
	}
	n := 0
	try := func(role, name string) bool {
		t.Helper()
		n++
		r := d.handlePKI(control.Request{Sub: control.PKIIssue, Name: "d" + strings.Repeat("x", n), CA: "site-ca", SANs: []string{name}, Role: role})
		if !r.OK && !strings.Contains(r.Error, "Only a superuser can sign or issue a certificate for") {
			t.Fatalf("%s: %s", name, r.Error)
		}
		return r.OK
	}
	if try("admin", "gw1.vpn.example") {
		t.Error("an admin got a certificate for the full name of the running configuration")
	}
	if !try("admin", "gw2.branch.example") {
		t.Error("an admin got no certificate for a name of no gateway")
	}
	// In the candidate only: the same.
	cand, _ := config.ParseFor([]byte(strings.Replace(text, "management: {hostname: gw2, ", "management: {hostname: gw2, domain: branch.example, ", 1)), "11111111-1111-4111-8111-111111111111", "gw1")
	if err := d.store.SetCandidate(cand); err != nil {
		t.Fatal(err)
	}
	if try("admin", "gw2.branch.example") {
		t.Error("an admin got a certificate for the full name of the candidate")
	}
	if !try("superuser", "gw2.branch.example") {
		t.Error("a superuser got none")
	}
}
