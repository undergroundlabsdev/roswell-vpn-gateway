// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/platform"
)

func sa(id uint32, name, identity string) platform.IKESA {
	remote := "192.0.2.3"
	if name == "other" {
		remote = "192.0.2.4"
	}
	return platform.IKESA{ID: id, Name: name, State: "ESTABLISHED", RemoteID: identity, Children: 1,
		Local: netip.MustParseAddr("192.0.2.1"), Remote: netip.MustParseAddr(remote)}
}

// left is the numbers of the IKE SAs still there.
func left(f *platform.Fake) string {
	var out []string
	for _, s := range f.SAs["VR-OUT-0001"] {
		out = append(out, fmt.Sprint(s.ID))
	}
	return strings.Join(out, " ")
}

// F27 (D361): revoking a certificate of the gateway's CA closes the IKE SA
// of the peer that proved itself with it, which IKEv2 would rekey for
// ever, and one whose peer cannot be told; a peer whose certificate is
// good keeps its tunnel.
func TestARevocationClosesTheTunnel(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, f := crlDaemon(t, &at)
	serial := map[string]string{}
	for _, n := range []string{"peer-a", "peer-b"} {
		if r := d.handlePKI(control.Request{Sub: control.PKIIssue, Name: n, CA: "site-ca", SANs: []string{n + ".example"}}); !r.OK {
			t.Fatal(r.Error)
		}
	}
	sn, _ := d.pki.Load()
	for _, i := range sn.CA("site-ca").Index.Issued {
		serial[i.Name] = i.Serial
	}
	f.SAs = map[string][]platform.IKESA{"VR-OUT-0001": {
		sa(1, "site-b", "peer-a.example"), sa(2, "site-b", "peer-b.example"), sa(3, "site-b", "CN=peer-a"),
		sa(4, "site-b", "who.example"), sa(5, "other", "peer-a.example")}}
	r := d.handlePKI(control.Request{Sub: control.PKIRevoke, CA: "site-ca", Name: serial["peer-a"]})
	if !r.OK {
		t.Fatalf("%+v", r)
	}
	if got := left(f); got != "2 5" {
		t.Errorf("IKE SAs left: %s, not 2 and 5", got)
	}
	if all := strings.Join(r.Report, "\n"); !strings.Contains(all, "IKE SA #1 ") || !strings.Contains(all, "revoked") || !strings.Contains(all, "#4") || strings.Contains(all, "#2 ") {
		t.Errorf("the answer:\n%s", all)
	}
	// Asked for again, it closes one that came up meanwhile.
	f.SAs["VR-OUT-0001"] = append(f.SAs["VR-OUT-0001"], sa(6, "site-b", "peer-a.example"))
	if r := d.handlePKI(control.Request{Sub: control.PKIRevoke, CA: "site-ca", Name: serial["peer-a"]}); !r.OK || left(f) != "2 5" {
		t.Errorf("again: %+v, left %s", r, left(f))
	}
	// The list signed again, with nothing new on it, closes nothing.
	if r := d.handlePKI(control.Request{Sub: control.PKIRenewCRL, Name: "site-ca"}); !r.OK || left(f) != "2 5" {
		t.Errorf("signed again: %+v, left %s", r, left(f))
	}
}

// A revocation made on the other member of a cluster arrives with its PKI
// and closes the tunnels of this member.
func TestARevocationOfTheOtherMember(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	a, _ := crlDaemon(t, &at)
	b, f := crlDaemon(t, &at)
	if r := a.handlePKI(control.Request{Sub: control.PKIIssue, Name: "peer-a", CA: "site-ca", SANs: []string{"peer-a.example"}}); !r.OK {
		t.Fatal(r.Error)
	}
	send := func(revision int) {
		t.Helper()
		files, err := a.pkiSync.Files()
		if err != nil {
			t.Fatal(err)
		}
		if said, err := (&clusterCtl{d: b}).takePKI(cluster.PKIBundle{Revision: revision, Force: true, Files: files}); err != nil {
			t.Fatal(said, err)
		}
	}
	send(5)
	f.SAs = map[string][]platform.IKESA{"VR-OUT-0001": {sa(1, "site-b", "peer-a.example"), sa(2, "other", "x")}}
	sn, _ := a.pki.Load()
	if r := a.handlePKI(control.Request{Sub: control.PKIRevoke, CA: "site-ca", Name: sn.CA("site-ca").Index.Issued[2].Serial}); !r.OK {
		t.Fatalf("%+v", r)
	}
	if send(6); left(f) != "2" {
		t.Errorf("IKE SAs left on the other member: %s, not 2", left(f))
	}
}

// Somebody else's CA lists serial numbers alone: a list with a new entry
// closes the tunnels of the VPN Connections that trust that CA, and says
// why; the same list again closes nothing.
func TestAnImportedCRLClosesTunnels(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, f := crlDaemon(t, &at)
	key := trustPartner(t, d, at)
	f.SAs = map[string][]platform.IKESA{"VR-OUT-0001": {sa(1, "site-b", "x.partner.example"), sa(2, "other", "y.example")}}
	sn, _ := d.pki.Load()
	send := func(number int64, serials ...int64) control.Response {
		t.Helper()
		var rev []pki.Revoked
		for _, s := range serials {
			rev = append(rev, pki.Revoked{Serial: big.NewInt(s), At: at})
		}
		crl, err := pki.CRL(sn.Anchor("partner").Cert, key, rev, number, at, at.Add(day))
		if err != nil {
			t.Fatal(err)
		}
		r := d.handlePKI(control.Request{Sub: control.PKIImportCRL, Name: "partner", PEM: string(crl)})
		if !r.OK {
			t.Fatalf("%+v", r)
		}
		return r
	}
	if send(1); left(f) != "1 2" {
		t.Errorf("an empty list closed tunnels: left %s", left(f))
	}
	if r := send(2, 99); left(f) != "2" || !strings.Contains(strings.Join(r.Report, " "), "the gateway cannot tell which certificate this peer showed") {
		t.Errorf("a new entry: left %s, %q", left(f), r.Report)
	}
	f.SAs["VR-OUT-0001"] = append(f.SAs["VR-OUT-0001"], sa(3, "site-b", "x.partner.example"))
	if send(3, 99); left(f) != "2 3" {
		t.Errorf("nothing new: left %s", left(f))
	}
}

// A VPN Connection that names its peer's certificate tells which one it
// is: its tunnel is closed for that one only, and the answer says that the
// certificate is still accepted there.
func TestARevocationOfAPinnedCertificate(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, f := crlDaemon(t, &at)
	for _, n := range []string{"peer-a", "peer-b"} {
		if r := d.handlePKI(control.Request{Sub: control.PKIIssue, Name: n, CA: "site-ca", SANs: []string{n + ".example"}}); !r.OK {
			t.Fatal(r.Error)
		}
	}
	c, err := config.Parse([]byte(strings.Replace(crlCfg, "ca: site-ca", "cert: peer-a", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.store.Promote(c, at, "test"); err != nil {
		t.Fatal(err)
	}
	st, _ := localstate.Load(d.lx.StateDir)
	if _, err := d.apply(c, st); err != nil {
		t.Fatal(err)
	}
	f.SAs = map[string][]platform.IKESA{"VR-OUT-0001": {sa(1, "site-b", "peer-a.example")}}
	sn, _ := d.pki.Load()
	issued := sn.CA("site-ca").Index.Issued
	if r := d.handlePKI(control.Request{Sub: control.PKIRevoke, CA: "site-ca", Name: issued[3].Serial}); !r.OK || left(f) != "1" || len(r.Report) != 0 {
		t.Errorf("another's certificate: %+v, left %q", r, left(f))
	}
	if r := d.handlePKI(control.Request{Sub: control.PKIRevoke, CA: "site-ca", Name: issued[2].Serial}); !r.OK || left(f) != "" || !strings.Contains(strings.Join(r.Report, " "), "names this certificate (peer-a) as the certificate of its peer") {
		t.Errorf("its own: %+v, left %q", r, left(f))
	}
}
