// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/cfgstore"
	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/engine"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/pkistore"
	"roswell-vpn-gateway/internal/pkisync"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/resolve"
)

const day = 24 * time.Hour

// A VPN Connection whose peer is accepted by a certificate of the
// gateway's own CA site-ca, so that the IKE daemon of OUT-0001 is given
// that CA's CRL.
const crlCfg = `
interfaces:
  - {label: OUT-0001, addresses: [192.0.2.1/24], gateways: [192.0.2.254]}
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
virtual_routers:
  - name: VR-01
    static_routes:
      - {destination: 10.203.10.0/24, next_hop: interface, interface: TUN-0001}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01, addresses: [169.254.2.1/30]}
vpn_connections:
  - name: site-b
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.3
    auth: {local: {method: certificate, cert: gw1}, peer: {method: certificate, ca: site-ca}}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0001
  - name: other
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.4
    auth: {local: {method: psk}, peer: {method: psk}, psk: not-a-real-key-of-anybody}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0002
`

type crlSup struct{ run map[string]string }

func (s *crlSup) Ensure(name string, argv, _ []string) bool {
	cmd := strings.Join(argv, " ")
	if s.run[name] == cmd {
		return false
	}
	s.run[name] = cmd
	return true
}
func (s *crlSup) Stop(name string) { delete(s.run, name) }
func (s *crlSup) Names() []string {
	var out []string
	for n := range s.run {
		out = append(out, n)
	}
	return out
}

// crlDaemon is a gateway with the fake platform, the CA site-ca (one of
// whose certificates is revoked), its certificate gw1, and crlCfg running
// and applied. The PKI's clock is *at.
func crlDaemon(t *testing.T, at *time.Time) (*daemon, *platform.Fake) {
	t.Helper()
	dir := t.TempDir()
	f := platform.NewFake()
	for i, n := range []string{"enX0", "enX1", "enX2"} {
		f.PortList = append(f.PortList, platform.Port{Name: n, MAC: "02:00:00:00:00:0" + string(rune('0'+i)), InDefault: true})
	}
	f.PortList[0].AdminUp, f.PortList[0].LinkUp, f.PortList[0].DefaultRoute = true, true, true
	st := &localstate.State{Labels: map[string]localstate.Assignment{
		"Mgmt":     {Device: "enX0", MAC: "02:00:00:00:00:00"},
		"OUT-0001": {Device: "enX1", MAC: "02:00:00:00:00:01"},
		"IN-0001":  {Device: "enX2", MAC: "02:00:00:00:00:02"},
	}}
	if err := localstate.Save(dir, st); err != nil {
		t.Fatal(err)
	}
	store, err := cfgstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte(crlCfg))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	if err := store.Promote(c, *at, "test"); err != nil {
		t.Fatal(err)
	}
	d := &daemon{
		lx:      &platform.Linux{SysRoot: dir, StateDir: dir},
		store:   store,
		eng:     &engine.Engine{P: f, Sup: &crlSup{run: map[string]string{}}},
		pki:     pkiStore(dir),
		pkiSync: &pkisync.Store{StateDir: dir},
		names:   resolve.Open(dir, nil),
		ctx:     context.Background(),
	}
	d.pki.Now = func() time.Time { return *at }
	d.eng.Creds = d.creds
	ask := func(req control.Request) {
		t.Helper()
		req.Op = control.OpPKI
		if r := d.handlePKI(req); !r.OK {
			t.Fatalf("%s: %s", req.Sub, r.Error)
		}
	}
	ask(control.Request{Sub: control.PKICACreate, Name: "site-ca"})
	ask(control.Request{Sub: control.PKIIssue, Name: "gw1", CA: "site-ca", SANs: []string{"192.0.2.1"}})
	ask(control.Request{Sub: control.PKIIssue, Name: "old", CA: "site-ca"})
	sn, _ := d.pki.Load()
	ask(control.Request{Sub: control.PKIRevoke, CA: "site-ca", Name: sn.CA("site-ca").Index.Issued[1].Serial})
	if _, err := d.apply(c, st); err != nil {
		t.Fatal(err)
	}
	return d, f
}

func crlFile(d *daemon) string { return filepath.Join(d.pki.SwanctlDir, "x509crl", "site-ca.crl") }

// ikeRestarts lists what in the fake's log since n started, restarted or
// stopped an IKE daemon.
func ikeRestarts(f *platform.Fake, n int) []string {
	var out []string
	for _, l := range f.Log[n:] {
		if strings.HasPrefix(l, "start ike") || strings.HasPrefix(l, "restart ike") || strings.HasPrefix(l, "stop ike") {
			out = append(out, l)
		}
	}
	return out
}

// A CRL of the gateway's CA in its renewal window is signed again (D342),
// with the same revoked certificate and the next number, and the IKE
// daemon that uses it is given the new one and loaded again, not
// restarted. Before the window, nothing happens.
func TestRenewedCRLReachesTheIKEDaemonWithoutARestart(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, f := crlDaemon(t, &at)
	if !strings.Contains(strings.Join(f.Log, "\n"), "load ike VR-OUT-0001") {
		t.Fatalf("not applied: %v", f.Log)
	}
	old, _ := os.ReadFile(crlFile(d))
	oldCRL, err := pki.ParseCRL(old)
	if err != nil {
		t.Fatal(err)
	}

	// Outside the window: nothing signed, nothing applied.
	at = at.Add(pkistore.CRLValidity - pkistore.CRLRenewBefore - day)
	n := len(f.Log)
	done, err := d.renewCRLs(at, crlTurn(d.crlView(at)))
	if err != nil || len(done) != 0 {
		t.Fatalf("signed %v, %v", done, err)
	}
	if b, _ := os.ReadFile(crlFile(d)); !bytes.Equal(b, old) || len(f.Log) != n {
		t.Fatalf("something changed outside the window: %v", f.Log[n:])
	}

	// In the window.
	at = at.Add(2 * day)
	done = d.crlRound(at)
	if len(done) != 1 || done[0] != "site-ca" {
		t.Fatalf("signed %v", done)
	}
	fresh, _ := os.ReadFile(crlFile(d))
	crl, err := pki.ParseCRL(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if crl.Number.Cmp(oldCRL.Number) <= 0 || len(crl.RevokedCertificateEntries) != 1 ||
		crl.RevokedCertificateEntries[0].SerialNumber.Cmp(oldCRL.RevokedCertificateEntries[0].SerialNumber) != 0 {
		t.Errorf("number %v after %v; revoked %v", crl.Number, oldCRL.Number, crl.RevokedCertificateEntries)
	}
	if !crl.NextUpdate.Equal(at.Add(pkistore.CRLValidity)) {
		t.Errorf("valid until %v", crl.NextUpdate)
	}
	if got := f.IKECredData["x509crl/site-ca.crl"]; !bytes.Equal(got, fresh) {
		t.Errorf("the IKE daemon was not given the new CRL")
	}
	log := strings.Join(f.Log[n:], "\n")
	if !strings.Contains(log, "load ike VR-OUT-0001") {
		t.Errorf("the IKE daemon was not loaded again: %v", f.Log[n:])
	}
	if r := ikeRestarts(f, n); len(r) != 0 {
		t.Errorf("IKE daemon restarted: %v", r)
	}
	// Signed once: the next round finds nothing.
	if again := d.crlRound(at.Add(time.Hour)); len(again) != 0 {
		t.Errorf("signed again: %v", again)
	}
}

// "vgw pki crl renew <ca>" signs a CA's CRL now, and the IKE daemon gets
// it without a restart; a name that is no CA of the gateway is refused.
func TestRenewCRLCommand(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, f := crlDaemon(t, &at)
	old, _ := os.ReadFile(crlFile(d))
	n := len(f.Log)
	at = at.Add(time.Hour)
	r := d.handlePKI(control.Request{Op: control.OpPKI, Sub: control.PKIRenewCRL, Name: "site-ca"})
	if !r.OK || !strings.Contains(r.Text, "Revocation list of CA site-ca signed again: number ") {
		t.Fatalf("%+v", r)
	}
	fresh, _ := os.ReadFile(crlFile(d))
	if bytes.Equal(fresh, old) || !bytes.Equal(f.IKECredData["x509crl/site-ca.crl"], fresh) {
		t.Error("the new CRL is not in place or not given to the IKE daemon")
	}
	if rs := ikeRestarts(f, n); len(rs) != 0 {
		t.Errorf("IKE daemon restarted: %v", rs)
	}
	if r := d.handlePKI(control.Request{Op: control.OpPKI, Sub: control.PKIRenewCRL, Name: "gw1"}); r.OK {
		t.Error("a certificate's CRL was signed")
	}
	if what := auditWhat(control.Request{Op: control.OpPKI, Sub: control.PKIRenewCRL, Name: "site-ca"}); what != "pki renew-crl site-ca" {
		t.Errorf("audit: %q", what)
	}
}

// The CRL of the gateway's CA shows among what expires (D342) once it is
// within the warning, and vgw pki list gives its date.
func TestOwnCRLIsWarnedOf(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, _ := crlDaemon(t, &at)
	for _, e := range d.expiries(at) {
		if e.Kind == pkistore.KindOwnCRL {
			t.Errorf("a fresh CRL is warned of: %+v", e)
		}
	}
	late := at.Add(pkistore.CRLValidity - 3*day)
	found := false
	for _, e := range d.expiries(late) {
		if e.Kind == pkistore.KindOwnCRL && e.Name == "site-ca" && !e.Expired {
			found = true
		}
	}
	if !found {
		t.Errorf("not warned of: %+v", d.expiries(late))
	}
	r := d.handlePKI(control.Request{Op: control.OpPKI, Sub: control.PKIList})
	// The list gives the date in UTC, as the CRL has it: in the evening of
	// a zone west of UTC, the local date is a day earlier.
	until := at.Add(pkistore.CRLValidity).UTC().Format("2006-01-02")
	if !strings.Contains(r.Text, "issued, CRL until "+until) {
		t.Errorf("list:\n%s", r.Text)
	}
	for _, it := range r.PKI {
		if it.Kind == control.PKIKindCA && it.CRLUntil != until {
			t.Errorf("item: %+v", it)
		}
	}
}

// Which member signs (D342).
func TestCRLTurn(t *testing.T) {
	const lo, hi = "1a2b", "9f8e"
	for _, c := range []struct {
		name string
		v    crlView
		want time.Duration
	}{
		{"by itself", crlView{}, pkistore.CRLRenewBefore},
		{"lower UUID, in step", crlView{clustered: true, me: lo, peer: hi, inStep: true}, pkistore.CRLRenewBefore},
		{"higher UUID, in step", crlView{clustered: true, me: hi, peer: lo, inStep: true}, 0},
		{"lower UUID, not in step", crlView{clustered: true, me: lo, peer: hi}, 0},
		{"no UUID", crlView{clustered: true, peer: hi, inStep: true}, 0},
		{"other away a while", crlView{clustered: true, me: hi, peer: lo, away: 10 * time.Minute}, 0},
		{"other away an hour, higher", crlView{clustered: true, me: hi, peer: lo, away: crlAway}, crlTakeover},
		{"other away an hour, lower", crlView{clustered: true, me: lo, peer: hi, away: crlAway}, crlTakeover},
	} {
		if got := crlTurn(c.v); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if crlTakeover >= pkistore.CRLRenewBefore || pkistore.CRLRenewBefore <= expiryWarn {
		t.Error("the takeover must come after the designated member's turn, and the turn before the warning")
	}
}

// crlView reads the cluster as it is: by itself, or a member whose last
// visit found both members with the same PKI, or one whose other member
// has not answered.
func TestCRLView(t *testing.T) {
	dir := t.TempDir()
	d := &daemon{lx: &platform.Linux{SysRoot: dir, StateDir: dir}, pkiSync: &pkisync.Store{StateDir: dir}}
	c := &clusterCtl{d: d}
	d.cluster = c
	now := time.Now()
	if v := d.crlView(now); v.clustered {
		t.Fatalf("by itself: %+v", v)
	}
	if _, err := identity.Ensure(dir, identity.Host{Name: "gw1"}, now); err != nil {
		t.Fatal(err)
	}
	id, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := cluster.SaveState(dir, &cluster.State{Mode: cluster.ModeClustered, Peer: &cluster.Member{UUID: "peer-uuid"}}); err != nil {
		t.Fatal(err)
	}
	m, _ := d.pkiSync.State()
	if err := d.pkiSync.SetSynced(m.Hash); err != nil {
		t.Fatal(err)
	}
	c.seen.ok, c.seen.at, c.lastOK = true, now.Add(-30*time.Second), now.Add(-30*time.Second)
	c.seen.sync.PKIAction = cluster.ActNone
	v := d.crlView(now)
	if !v.clustered || !v.inStep || v.me != id.UUID || v.peer != "peer-uuid" || v.away != 0 {
		t.Errorf("in step: %+v", v)
	}
	c.seen.sync.PKIAction = cluster.ActWait
	if v := d.crlView(now); v.inStep {
		t.Errorf("the other member has a newer PKI: %+v", v)
	}
	c.seen.ok, c.seen.at = false, now.Add(-10*time.Second)
	c.lastOK = now.Add(-2 * time.Hour)
	if v := d.crlView(now); v.inStep || v.away < 2*time.Hour-time.Minute {
		t.Errorf("away: %+v", v)
	}
	c.lastOK, c.started = time.Time{}, now.Add(-3*time.Hour)
	if v := d.crlView(now); v.inStep || v.away < 3*time.Hour-time.Minute {
		t.Errorf("never answered since the start: %+v", v)
	}
}

// Two members with the same PKI, both in the window: only one signs, the
// other takes its PKI as it takes any change, and nothing conflicts.
func TestTwoMembersRenewWithoutAConflict(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	a, _ := crlDaemon(t, &at)
	b, _ := crlDaemon(t, &at)
	// b holds a's PKI, and both know they hold the same.
	files, err := a.pkiSync.Files()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.pkiSync.Take(files, 5); err != nil {
		t.Fatal(err)
	}
	ma, _ := a.pkiSync.State()
	if err := a.pkiSync.SetSynced(ma.Hash); err != nil {
		t.Fatal(err)
	}
	state := func(d *daemon) cluster.ConfigState {
		m, err := d.pkiSync.State()
		if err != nil {
			t.Fatal(err)
		}
		return cluster.ConfigState{Revision: m.Revision, Hash: m.Hash, Synced: m.Synced, Adopt: m.Adopt, Force: m.Force}
	}
	if act := cluster.SyncAction(state(a), state(b)); act != cluster.ActNone {
		t.Fatalf("before: %s", act)
	}
	const ua, ub = "1111", "2222"
	at = at.Add(pkistore.CRLValidity - pkistore.CRLRenewBefore + day)
	// Both look, in either order, each with the other in step.
	doneB, _ := b.renewCRLs(at, crlTurn(crlView{clustered: true, me: ub, peer: ua, inStep: true}))
	doneA, _ := a.renewCRLs(at, crlTurn(crlView{clustered: true, me: ua, peer: ub, inStep: true}))
	if len(doneA) != 1 || len(doneB) != 0 {
		t.Fatalf("signed: a %v, b %v", doneA, doneB)
	}
	if act := cluster.SyncAction(state(a), state(b)); act != cluster.ActPush {
		t.Fatalf("a: %s, want %s", act, cluster.ActPush)
	}
	if act := cluster.SyncAction(state(b), state(a)); act != cluster.ActWait {
		t.Fatalf("b: %s, want %s", act, cluster.ActWait)
	}
	// The visit: a sends, b takes.
	ma, files, err = a.pkiSync.Out(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.pkiSync.Take(files, ma.Revision); err != nil {
		t.Fatal(err)
	}
	if err := a.pkiSync.SetSynced(pkisync.Hash(files)); err != nil {
		t.Fatal(err)
	}
	// b looks again, now in step: nothing is due any more.
	if again, _ := b.renewCRLs(at.Add(time.Hour), crlTurn(crlView{clustered: true, me: ub, peer: ua, inStep: true, away: 0})); len(again) != 0 {
		t.Fatalf("b signed again: %v", again)
	}
	if again, _ := a.renewCRLs(at.Add(time.Hour), crlTurn(crlView{clustered: true, me: ua, peer: ub, inStep: true})); len(again) != 0 {
		t.Fatalf("a signed again: %v", again)
	}
	if act := cluster.SyncAction(state(a), state(b)); act != cluster.ActNone {
		t.Fatalf("after: %s", act)
	}
	if bb, _ := os.ReadFile(crlFile(b)); !bytes.Equal(bb, mustRead(t, crlFile(a))) {
		t.Error("the members hold different CRLs")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
