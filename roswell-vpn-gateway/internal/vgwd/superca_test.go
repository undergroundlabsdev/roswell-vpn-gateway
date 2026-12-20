// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/pkistore"
)

const ldapCfg = `
admin_authentication:
  ldap:
    enabled: true
    servers: [ldap.example]
    trusted_ca: TRUSTED
    base_dn: dc=example,dc=com
    roles:
      - {group: "cn=vpn,dc=example,dc=com", role: superuser}
`

// F23 (D361): the CA that vouches for the LDAP servers says who is an
// admin. Only a superuser, or root on the gateway, has it or a CA below it
// sign or issue, as soon as the candidate names it; an admin still signs
// with every other CA of the gateway.
func TestTheDirectorysCASignsForASuperuser(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, _ := crlDaemon(t, &at)
	for _, n := range []string{"vpn-ca", "corp-ca"} {
		if r := d.handlePKI(control.Request{Sub: control.PKICACreate, Name: n}); !r.OK {
			t.Fatal(r.Error)
		}
	}
	// below-ca was issued by corp-ca.
	if _, err := d.pki.CreateIntermediateCA("below-ca", "corp-ca", pki.CAOptions{Subject: pki.Subject{CN: "below"}, KeyType: pki.ECDSAP384, Validity: day}, true); err != nil {
		t.Fatal(err)
	}
	// The trusted copy under another name is the same CA.
	ca, err := d.pki.Export("corp-ca", pkistore.ExportCert, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.pki.ImportAnchor("directory", ca); err != nil {
		t.Fatal(err)
	}
	key, _ := pki.GenerateKey(pki.ECDSAP256)
	csr, err := pki.CreateCSR(key, pki.Subject{CN: "ldap.example"}, []string{"ldap.example"})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	try := func(role, ca string) bool {
		t.Helper()
		n++
		name := "c" + string(rune('a'+n/26)) + string(rune('a'+n%26))
		sign := d.handlePKI(control.Request{Sub: control.PKISign, Name: name, CA: ca, PEM: string(csr), Role: role, Root: role == "root"})
		issue := d.handlePKI(control.Request{Sub: control.PKIIssue, Name: name, CA: ca, Role: role, Root: role == "root"})
		if sign.OK != issue.OK {
			t.Errorf("%s with %s: sign %v (%s), issue %v (%s)", role, ca, sign.OK, sign.Error, issue.OK, issue.Error)
		}
		return sign.OK
	}
	for _, ca := range []string{"vpn-ca", "corp-ca", "below-ca"} {
		if !try("admin", ca) {
			t.Errorf("without LDAP, an admin may not sign with %s", ca)
		}
	}
	for _, trusted := range []string{"corp-ca", "directory"} {
		for _, running := range []bool{false, true} {
			c, err := config.Parse([]byte(crlCfg + strings.Replace(ldapCfg, "TRUSTED", trusted, 1)))
			if err != nil {
				t.Fatal(err)
			}
			plain, _ := config.Parse([]byte(crlCfg))
			if running {
				err = d.store.Promote(c, at, "test")
				if err == nil {
					err = d.store.SetCandidate(plain)
				}
			} else if err = d.store.Promote(plain, at, "test"); err == nil {
				err = d.store.SetCandidate(c)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, ca := range []string{"corp-ca", "below-ca"} {
				if try("admin", ca) || try("", ca) {
					t.Errorf("an admin signed with %s while LDAP trusts %s (running: %v)", ca, trusted, running)
				}
				if !try("superuser", ca) || !try("root", ca) {
					t.Errorf("a superuser or root could not sign with %s", ca)
				}
			}
			if !try("admin", "vpn-ca") {
				t.Error("an admin may not sign with a CA LDAP does not trust")
			}
		}
	}
}
