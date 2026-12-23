// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/pki"
)

const twoGateways = `schema_version: 2
gateways:
  - uuid: 11111111-1111-4111-8111-111111111111
    name: gw1
    management: {hostname: gw1, addresses: [172.30.10.11/24], dns_search: [corp.example], ports: [{label: Mgmt-02, addresses: ["fd00:31::11/64"]}]}
    web_certificates: {classical: web}
  - uuid: 22222222-2222-4222-8222-222222222222
    name: gw2
    management: {hostname: gw2, addresses: [172.30.10.12/24]}
`

// F76 (D363): a certificate for a name or an address of a web interface, of
// this gateway or the other member, is signed and issued for a superuser or
// root alone; for a VPN's names an admin still has both.
func TestNamesOfTheWebInterfaceAreForSuperusers(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, _ := crlDaemon(t, &at)
	if r := d.handlePKI(control.Request{Sub: control.PKIIssue, Name: "web", CA: "site-ca", SANs: []string{"vpn-admin.corp.example", "172.30.10.99"}, Root: true}); !r.OK {
		t.Fatal(r.Error)
	}
	c, err := config.ParseFor([]byte(twoGateways), "11111111-1111-4111-8111-111111111111", "gw1")
	if err != nil {
		t.Fatal(err)
	}
	d.store.SetGateway("11111111-1111-4111-8111-111111111111", "gw1")
	if err := d.store.Promote(c, at, "test"); err != nil {
		t.Fatal(err)
	}
	if err := cluster.SaveState(d.lx.StateDir, &cluster.State{Mode: cluster.ModeClustered, Peer: &cluster.Member{UUID: "2", Name: "gw2", Addresses: []string{"172.30.10.12", "fd00:30::12"}}}); err != nil {
		t.Fatal(err)
	}
	key, _ := pki.GenerateKey(pki.ECDSAP256)
	n := 0
	try := func(role string, names []string, csr bool) bool {
		t.Helper()
		n++
		req := control.Request{Sub: control.PKIIssue, Name: "c" + strings.Repeat("x", n%25) + string(rune('a'+n/25)), CA: "site-ca", SANs: names, Role: role, Root: role == "root"}
		if csr {
			b, err := pki.CreateCSR(key, pki.Subject{CN: "x"}, names)
			if err != nil {
				t.Fatal(err)
			}
			req.Sub, req.PEM, req.SANs = control.PKISign, string(b), nil
		}
		r := d.handlePKI(req)
		if !r.OK && !strings.Contains(r.Error, "Only a superuser can sign or issue a certificate for") {
			t.Fatalf("%v: %s", names, r.Error)
		}
		return r.OK
	}
	for _, csr := range []bool{false, true} {
		for _, own := range []string{"gw1", "GW1.corp.example", "gw1.corp.example.", "*.corp.example", "172.30.10.11", "fd00:31::11", "FD00:31:0::11", "gw2", "172.30.10.12", "fd00:30::12", "vpn-admin.corp.example", "172.30.10.99"} {
			for _, role := range []string{"admin", ""} {
				if try(role, []string{"site-b.example", own}, csr) {
					t.Errorf("role %q got a certificate for %s (from a request: %v)", role, own, csr)
				}
			}
		}
		for _, other := range []string{"gw1.vpn.example", "site-b.corp.example", "203.0.113.1", "*.example", "gw10", "admin@corp.example"} {
			if !try("admin", []string{other}, csr) {
				t.Errorf("an admin got no certificate for %s (from a request: %v)", other, csr)
			}
		}
	}
	for _, role := range []string{"superuser", "root"} {
		if !try(role, []string{"gw1.corp.example", "172.30.10.12"}, true) || !try(role, []string{"gw1.corp.example"}, false) {
			t.Errorf("%s got none", role)
		}
	}
}

// F25's rest (D363): while RADIUS or TACACS+ is asked, a management label is
// a superuser's to give or clear, as the addresses and routes are.
func TestManagementLabelsWhileLoginsAreSteered(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, f := crlDaemon(t, &at)
	plain, _ := config.Parse([]byte(crlCfg))
	on, err := config.Parse([]byte(crlCfg + "\nadmin_authentication:\n  radius: {enabled: true, servers: [10.0.0.1], secret: a-secret-of-16-at-least, roles: [{value: a, role: superuser}]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(role, label, device string) control.Response {
		st, err := localstate.Load(d.lx.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		return d.opLabel(control.Request{Op: control.OpLabel, Label: label, Device: device, Role: role, Root: role == "root"}, st)
	}
	const why = "only a superuser can give or clear the label of a management interface"
	for what, set := range map[string][2]*config.Config{"running": {on, plain}, "candidate": {plain, on}} {
		if err := d.store.Promote(set[0], at, "test"); err != nil {
			t.Fatal(err)
		}
		if err := d.store.SetCandidate(set[1]); err != nil {
			t.Fatal(err)
		}
		n := len(f.Log)
		for _, role := range []string{"admin", ""} {
			for _, device := range []string{"enX9", ""} {
				if r := ask(role, "Mgmt-02", device); r.OK || !strings.Contains(r.Error, why) {
					t.Errorf("RADIUS %s, role %q, device %q: %+v", what, role, device, r)
				}
			}
		}
		if len(f.Log) != n {
			t.Errorf("something was done: %v", f.Log[n:])
		}
		for _, role := range []string{"superuser", "root"} {
			if r := ask(role, "Mgmt-02", "enX9"); strings.Contains(r.Error, why) {
				t.Errorf("%s: %+v", role, r)
			}
		}
		if r := ask("admin", "IN-0002", "enX9"); strings.Contains(r.Error, why) {
			t.Errorf("another label: %+v", r)
		}
	}
	if err := d.store.Promote(plain, at, "test"); err != nil {
		t.Fatal(err)
	}
	if r := ask("admin", "Mgmt-02", "enX9"); strings.Contains(r.Error, why) {
		t.Errorf("without RADIUS: %+v", r)
	}
}
