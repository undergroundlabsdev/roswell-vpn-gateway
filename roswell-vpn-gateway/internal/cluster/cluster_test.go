// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package cluster

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/identity"
)

// gateway stands in for vgwd on one gateway: real identity files in a
// directory of its own, and the secrets the channel's process never holds.
type gateway struct {
	mu sync.Mutex
	// the pictures of the login page it has, and the ones its configuration names
	pictures map[string][]byte
	wants    []string
	dir      string
	name     string
	password string
	release  string
	fips     bool
	fails    int
	token    string
	peer     *Member
	seen     []string
	// the running configuration and what the store knows of it
	text   []byte
	cfg    ConfigState
	taken  int // configurations taken from the other member
	refuse string
	// the PKI and what is known of it
	files     map[string][]byte
	pki       ConfigState
	pkiTaken  int
	pkiRefuse string
	order     []string // what arrived, in the order it did
	// the admin accounts; nil state: the API server has not reported
	accounts []byte
	acc      *ConfigState
	// the SSH keys of those accounts (D362), one letter each; nil state: a
	// release before 1.12, which knows none
	keys string
	full *ConfigState
	// used: the codes the other member told of (D363); takesUsed: it knows
	// the message
	used      []UsedCode
	takesUsed bool
}

func newGateway(t *testing.T, name, password string) *gateway {
	t.Helper()
	g := &gateway{dir: t.TempDir(), name: name, password: password, release: "1.0.0"}
	if _, err := identity.Ensure(g.dir, identity.Host{Name: name}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return g
}

func (g *gateway) Info() (Info, error) {
	id, err := identity.Load(g.dir)
	if err != nil {
		return Info{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	cfg := g.cfg
	cfg.Hash = HashOf(g.text)
	certs := g.pki
	certs.Hash = PKIHash(g.files)
	if certs.Synced == "" && len(g.files) == 0 {
		certs.Synced = certs.Hash
	}
	var acc *ConfigState
	if g.acc != nil {
		a := *g.acc
		a.Hash = HashOf(g.accounts)
		acc = &a
	}
	var full *ConfigState
	if g.full != nil {
		f := *g.full
		f.Hash = AccountsKeysHash(g.accounts, []byte(g.keys))
		full = &f
	}
	return Info{Release: g.release, FIPS: g.fips, HasCAKey: id.HasCAKey, Config: cfg, PKI: certs, Accounts: acc, AccountsKeys: full, UsedCodes: g.takesUsed, Me: Member{UUID: id.UUID, Name: g.name, Addresses: []string{"127.0.0.1"}}}, nil
}

func (g *gateway) Proof(exp []byte, cert, role string) ([]byte, error) {
	return Proof(g.password, exp, cert, role), nil
}

func (g *gateway) Verify(exp []byte, cert, role string, proof []byte, from string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fails >= EnrolAttempts {
		return "", errors.New("closed")
	}
	if !SameProof(Proof(g.password, exp, cert, role), proof) {
		g.fails++
		return "", errors.New("wrong")
	}
	g.token = fmt.Sprintf("token-%d", time.Now().UnixNano())
	return g.token, nil
}

func (g *gateway) Request() ([]byte, error) { return identity.NewRequest(g.dir) }

func (g *gateway) Enrol(token string, csr []byte, peer Member) ([]byte, []byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if token == "" || token != g.token {
		return nil, nil, errors.New("no proof came before this request")
	}
	g.token = ""
	cert, ca, uuid, err := identity.IssueFor(g.dir, csr, time.Now())
	if err != nil {
		return nil, nil, err
	}
	if uuid != peer.UUID {
		return nil, nil, errors.New("the request is for another gateway than the one that said hello")
	}
	g.peer = &peer
	return cert, ca, nil
}

func (g *gateway) Install(cert, ca []byte, peer Member) error {
	if err := identity.Install(g.dir, cert, ca, time.Now()); err != nil {
		return err
	}
	g.peer = &peer
	return nil
}

func (g *gateway) CAKey() ([]byte, error)        { return identity.CAKey(g.dir) }
func (g *gateway) InstallCAKey(key []byte) error { return identity.InstallCAKey(g.dir, key) }
func (g *gateway) ConfigOut(atLeast int) (Bundle, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cfg.Revision < atLeast {
		g.cfg.Revision = atLeast
	}
	return Bundle{Revision: g.cfg.Revision, Force: g.cfg.Force, Text: g.text}, nil
}

// ConfigIn takes a configuration as vgwd does: when this member has no
// commit of its own since the two were in step, or was told to adopt, or
// the sender's admin chose the sender's.
func (g *gateway) ConfigIn(b Bundle) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refuse != "" {
		return "", errors.New(g.refuse)
	}
	if !(g.cfg.Adopt || b.Force || HashOf(g.text) == g.cfg.Synced) {
		return "", errors.New("this member has committed changes of its own")
	}
	g.text, g.taken = b.Text, g.taken+1
	g.order = append(g.order, "configuration")
	g.cfg = ConfigState{Revision: b.Revision, Synced: HashOf(b.Text)}
	return "applied on " + g.name, nil
}

func (g *gateway) ConfigSynced(hash string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cfg.Synced, g.cfg.Force = hash, false
	return nil
}

func (g *gateway) PKIOut(atLeast int) (PKIBundle, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pki.Revision < atLeast {
		g.pki.Revision = atLeast
	}
	return PKIBundle{Revision: g.pki.Revision, Force: g.pki.Force, Files: g.files}, nil
}

// PKIIn takes a PKI as vgwd does, by the rules of ConfigIn.
func (g *gateway) PKIIn(b PKIBundle) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pkiRefuse != "" {
		return "", errors.New(g.pkiRefuse)
	}
	synced := g.pki.Synced
	if synced == "" && len(g.files) == 0 {
		synced = PKIHash(g.files)
	}
	if !(g.pki.Adopt || b.Force || PKIHash(g.files) == synced) {
		return "", errors.New("this member's certificates have changed")
	}
	g.files, g.pkiTaken = b.Files, g.pkiTaken+1
	g.pki = ConfigState{Revision: b.Revision, Synced: PKIHash(b.Files)}
	g.order = append(g.order, "PKI")
	return "taken on " + g.name, nil
}

func (g *gateway) PKISynced(hash string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pki.Synced, g.pki.Force, g.pki.Adopt = hash, false, false
	return nil
}

func (g *gateway) AccountsOut(atLeast int, withKeys bool) (AccountsBundle, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.acc
	if withKeys {
		st = g.full
	}
	if st.Revision < atLeast {
		st.Revision = atLeast
	}
	b := AccountsBundle{Revision: st.Revision, Force: st.Force, Data: g.accounts, WithKeys: withKeys}
	if withKeys {
		b.Keys = []byte(g.keys)
	}
	return b, nil
}

func (g *gateway) AccountsIn(b AccountsBundle) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.acc == nil {
		return "", errors.New("the web service on this member does not answer")
	}
	if b.WithKeys && g.full == nil {
		return "", errors.New("accounts with keys for a release that knows none")
	}
	st, hash := g.acc, HashOf(g.accounts)
	if b.WithKeys {
		st, hash = g.full, AccountsKeysHash(g.accounts, []byte(g.keys))
	}
	if !(st.Adopt || b.Force || b.Merge || hash == st.Synced) {
		return "", errors.New("this member's accounts have changed")
	}
	g.accounts = b.Data
	g.acc = &ConfigState{Revision: b.Revision, Synced: HashOf(b.Data)}
	if b.WithKeys {
		g.full = &ConfigState{Revision: b.Revision, Synced: b.Hash()}
		if b.Merge {
			for _, k := range g.keys {
				if !strings.ContainsRune(string(b.Keys), k) {
					b.Keys = append(b.Keys, byte(k))
					g.full.Revision++
				}
			}
			slices.Sort(b.Keys)
		}
		g.keys = string(b.Keys)
	}
	g.order = append(g.order, "accounts")
	return "taken on " + g.name, nil
}

func (g *gateway) AssetsWanted() ([]string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, h := range g.wants {
		if g.pictures[h] == nil {
			out = append(out, h)
		}
	}
	return out, nil
}

func (g *gateway) AssetOut(hash string) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pictures[hash] == nil {
		return nil, errors.New("not here")
	}
	return g.pictures[hash], nil
}

func (g *gateway) AssetIn(a Asset) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pictures == nil {
		g.pictures = map[string][]byte{}
	}
	g.pictures[a.Hash] = a.Data
	return nil
}

func (g *gateway) DiagOut(request []byte) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refuse != "" {
		return nil, errors.New(g.refuse)
	}
	return append([]byte("ran "), request...), nil
}

func (g *gateway) UsedCodesIn(used []UsedCode) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refuse != "" {
		return errors.New(g.refuse)
	}
	g.used = append(g.used, used...)
	return nil
}

func (g *gateway) StatusOut() ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refuse != "" {
		return nil, errors.New(g.refuse)
	}
	return []byte(`{"name":"` + g.name + `","tunnels":3}`), nil
}

func (g *gateway) AccountsSynced(hash string, withKeys bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if withKeys {
		g.full.Synced, g.full.Force, g.full.Adopt = hash, false, false
		hash = HashOf(g.accounts)
	}
	g.acc.Synced, g.acc.Force, g.acc.Adopt = hash, false, false
	return nil
}

// issue is a change of this gateway's PKI: a file more, the next revision.
func (g *gateway) issue(name, text string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	files := map[string][]byte{}
	for k, v := range g.files {
		files[k] = v
	}
	files[name] = []byte(text)
	g.files = files
	g.pki.Revision++
}

// commit is a commit on this gateway: a new text, the next revision.
func (g *gateway) commit(text string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.text = []byte(text)
	g.cfg.Revision++
}

func (g *gateway) Seen(ok bool, peer Info, detail string, _ Sync) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.seen = append(g.seen, fmt.Sprintf("%v %s %s", ok, peer.Me.Name, detail))
	return nil
}

func (g *gateway) keypair(t *testing.T) (tls.Certificate, *x509.Certificate, *identity.Loaded) {
	t.Helper()
	c, k, _ := identity.Paths(g.dir)
	pair, err := tls.LoadX509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.Load(g.dir)
	if err != nil {
		t.Fatal(err)
	}
	return pair, id.Gateway, id
}

// listen serves connections on a loopback port with handle, and returns
// the port's address. The join dials the fixed cluster port, so the tests
// reach the handshake through joinTo.
func listen(t *testing.T, cfg *tls.Config, handle func(*tls.Conn)) net.Addr {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c.(*tls.Conn)) }()
		}
	}()
	return ln.Addr()
}

// joinTo is Join against an address with a port of the test's choosing.
func joinTo(addr net.Addr, code string, root Root) error {
	raw, err := net.DialTimeout("tcp", addr.String(), 5*time.Second)
	if err != nil {
		return err
	}
	defer raw.Close()
	return joinOver(raw, code, root)
}

func TestTwoGatewaysFormACluster(t *testing.T) {
	a, b := newGateway(t, "gw1", "correct horse battery"), newGateway(t, "gw2", "correct horse battery")
	pairA, certA, idA := a.keypair(t)
	done := make(chan error, 1)
	addr := listen(t, EnrolConfig(pairA), func(c *tls.Conn) { done <- ServeEnrol(c, certA, a) })
	if err := joinTo(addr, JoinCode(certA), b); err != nil {
		t.Fatalf("join: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("establishing side: %v", err)
	}
	// Each recorded the other; B holds A's CA and a certificate from it,
	// and not yet the CA's key.
	_, _, idB := b.keypair(t)
	if a.peer == nil || a.peer.UUID != idB.UUID || b.peer == nil || b.peer.UUID != idA.UUID {
		t.Fatalf("peers: %+v %+v", a.peer, b.peer)
	}
	if identity.Fingerprint(idB.CA) != identity.Fingerprint(idA.CA) || idB.HasCAKey {
		t.Fatal("the new member does not hold the established gateway's CA, or already has its key")
	}

	// Now the channel proper: mutual TLS. A visits B and brings the CA key.
	pairB, _, _ := b.keypair(t)
	addrB := listen(t, ServerConfig(pairB, idB.CA, idA.UUID), func(c *tls.Conn) { _ = Serve(c, b) })
	info, err := callTo(addrB, pairA, idA.CA, idB.UUID, true, a)
	if err != nil || info.Me.Name != "gw2" || !info.HasCAKey {
		t.Fatalf("call: %v %+v", err, info)
	}
	if _, _, idB = b.keypair(t); !idB.HasCAKey {
		t.Fatal("the CA key did not arrive")
	}
	// A second visit has nothing to bring.
	if info, err := callTo(addrB, pairA, idA.CA, idB.UUID, true, a); err != nil || !info.HasCAKey {
		t.Fatalf("second call: %v", err)
	}
	// And B visits A the same way.
	addrA := listen(t, ServerConfig(pairA, idA.CA, idB.UUID), func(c *tls.Conn) { _ = Serve(c, a) })
	if info, err := callTo(addrA, pairB, idB.CA, idA.UUID, false, b); err != nil || info.Me.Name != "gw1" {
		t.Fatalf("B to A: %v", err)
	}
}

func TestAWrongPasswordIsRefusedAndCounted(t *testing.T) {
	a := newGateway(t, "gw1", "correct horse battery")
	pairA, certA, idA := a.keypair(t)
	addr := listen(t, EnrolConfig(pairA), func(c *tls.Conn) { _ = ServeEnrol(c, certA, a) })
	for i := 0; i < EnrolAttempts; i++ {
		b := newGateway(t, "gw2", "wrong password here")
		err := joinTo(addr, JoinCode(certA), b)
		if err == nil || !strings.Contains(err.Error(), "one-time password is not correct") {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if _, _, idB := b.keypair(t); identity.Fingerprint(idB.CA) == identity.Fingerprint(idA.CA) {
			t.Fatal("a refused gateway took the CA")
		}
	}
	if a.fails != EnrolAttempts || a.peer != nil {
		t.Fatalf("%d failures counted, peer %+v", a.fails, a.peer)
	}
	// After five failures even the right password is no longer taken.
	if err := joinTo(addr, JoinCode(certA), newGateway(t, "gw2", "correct horse battery")); err == nil {
		t.Error("joined after the attempts were used up")
	}
}

func TestTheNewMemberRefusesAGatewayThatDoesNotKnowThePassword(t *testing.T) {
	// Someone answers on the cluster port and accepts any proof, hoping
	// to hand the new member his own CA.
	rogue := newGateway(t, "rogue", "anything")
	pair, cert, _ := rogue.keypair(t)
	addr := listen(t, EnrolConfig(pair), func(c *tls.Conn) { _ = ServeEnrol(c, cert, acceptAny{rogue}) })
	b := newGateway(t, "gw2", "correct horse battery")
	_, _, before := b.keypair(t)
	err := joinTo(addr, JoinCode(cert), b)
	if err == nil || !strings.Contains(err.Error(), "does not know the one-time password") {
		t.Fatalf("%v", err)
	}
	if _, _, after := b.keypair(t); identity.Fingerprint(after.CA) != identity.Fingerprint(before.CA) || b.peer != nil {
		t.Error("the new member took something from a gateway that did not prove itself")
	}
}

// Someone who answers in the established gateway's place shows his own
// certificate: the new member stops there, and sends no proof of the
// password that could be guessed at (D294).
func TestTheNewMemberChecksTheFingerprintFirst(t *testing.T) {
	a := newGateway(t, "gw1", "correct horse battery")
	_, certA, _ := a.keypair(t)
	rogue := newGateway(t, "rogue", "anything")
	pair, _, _ := rogue.keypair(t)
	got := make(chan *message, 1)
	addr := listen(t, EnrolConfig(pair), func(c *tls.Conn) {
		m, err := newLink(c).read(kindHello)
		if err != nil {
			got <- nil
			return
		}
		got <- &m
	})
	err := joinTo(addr, JoinCode(certA), newGateway(t, "gw2", "correct horse battery"))
	if err == nil || !strings.Contains(err.Error(), "which is not the fingerprint that you typed") {
		t.Fatalf("%v", err)
	}
	if m := <-got; m != nil && len(m.Proof) > 0 {
		t.Fatal("a proof of the password went to a gateway with another certificate")
	}
}

func TestJoinCodes(t *testing.T) {
	a := newGateway(t, "gw1", "x")
	_, cert, _ := a.keypair(t)
	code := JoinCode(cert)
	if len(code) != 24 || strings.Count(code, "-") != 4 {
		t.Fatalf("%q", code)
	}
	for _, typed := range []string{code, strings.ToLower(code), strings.ReplaceAll(code, "-", ""), strings.ReplaceAll(code, "-", " ")} {
		if !matchesJoinCode(cert, typed) {
			t.Errorf("%q not taken", typed)
		}
	}
	for _, typed := range []string{"", code[:len(code)-1], code + "0", "ZZZZ" + code[4:]} {
		if matchesJoinCode(cert, typed) {
			t.Errorf("%q taken", typed)
		}
	}
}

type acceptAny struct{ *gateway }

func (a acceptAny) Verify([]byte, string, string, []byte, string) (string, error) {
	a.gateway.token = "t"
	return "t", nil
}

func TestGatewaysThatDoNotFitAreToldWhy(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(a, b *gateway)
		want   string
	}{
		"release": {func(a, b *gateway) { b.release = "1.1.0" }, "different software releases (1.0.0 here, 1.1.0 there)"},
		"fips":    {func(a, b *gateway) { a.fips = true }, "the FIPS mode is different on the two gateways (on here, off there)"},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := newGateway(t, "gw1", "correct horse battery"), newGateway(t, "gw2", "correct horse battery")
			tc.change(a, b)
			pairA, certA, _ := a.keypair(t)
			addr := listen(t, EnrolConfig(pairA), func(c *tls.Conn) { _ = ServeEnrol(c, certA, a) })
			err := joinTo(addr, JoinCode(certA), b)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v", err)
			}
			if a.peer != nil || b.peer != nil {
				t.Error("a member was recorded although the join was refused")
			}
		})
	}
}

func TestOnlyTheOtherMemberIsAnswered(t *testing.T) {
	a, b := newGateway(t, "gw1", "correct horse battery"), newGateway(t, "gw2", "correct horse battery")
	pairA, certA, idA := a.keypair(t)
	addr := listen(t, EnrolConfig(pairA), func(c *tls.Conn) { _ = ServeEnrol(c, certA, a) })
	if err := joinTo(addr, JoinCode(certA), b); err != nil {
		t.Fatal(err)
	}
	pairB, _, idB := b.keypair(t)
	addrA := listen(t, ServerConfig(pairA, idA.CA, idB.UUID), func(c *tls.Conn) { _ = Serve(c, a) })

	// A gateway of another cluster: a certificate of another CA.
	stranger := newGateway(t, "stranger", "x")
	pairS, _, idS := stranger.keypair(t)
	if _, err := callTo(addrA, pairS, idA.CA, idB.UUID, false, stranger); err == nil {
		t.Error("a certificate of another CA was accepted")
	}
	// A certificate of this cluster's CA, but for a gateway that is not
	// the recorded member.
	third := newGateway(t, "third", "x")
	csr, _ := identity.NewRequest(third.dir)
	cert, ca, _, err := identity.IssueFor(a.dir, csr, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := identity.Install(third.dir, cert, ca, time.Now()); err != nil {
		t.Fatal(err)
	}
	pairT, _, _ := third.keypair(t)
	if _, err := callTo(addrA, pairT, idA.CA, idB.UUID, false, third); err == nil {
		t.Error("a gateway that is not the member was accepted")
	}
	// And the caller checks the answerer the same way: B does not talk to
	// a listener that is not A.
	addrS := listen(t, ServerConfig(pairS, idS.CA, idB.UUID), func(c *tls.Conn) { _ = Serve(c, stranger) })
	if _, err := callTo(addrS, pairB, idB.CA, idA.UUID, false, b); err == nil {
		t.Error("the member talked to a listener that is not the other member")
	}
	// The member itself is answered.
	if _, err := callTo(addrA, pairB, idB.CA, idA.UUID, false, b); err != nil {
		t.Errorf("the member was refused: %v", err)
	}
	// Without a client certificate there is no conversation at all.
	raw, err := tls.Dial("tcp", addrA.String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err == nil {
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = raw.Write([]byte(`{"kind":"hello","channel":1}` + "\n"))
		if n, _ := raw.Read(make([]byte, 64)); n > 0 {
			t.Error("a client without a certificate was answered")
		}
		raw.Close()
	}
}

func TestAddressesAndSubnets(t *testing.T) {
	got := Order([]string{"172.30.103.12", "fe80::1", "fd00:7ac0::12", "::1", "bad", "2001:db8::12"})
	if fmt.Sprint(got) != "[fd00:7ac0::12 2001:db8::12 172.30.103.12]" {
		t.Errorf("%v", got)
	}
	own := []netip.Prefix{netip.MustParsePrefix("172.30.103.11/24"), netip.MustParsePrefix("fd00:7ac0::11/64")}
	for addr, want := range map[string]bool{
		"172.30.103.12": true, "fd00:7ac0::12": true,
		"172.30.103.11": false, // its own address
		"172.30.104.12": false, "2001:db8::1": false,
	} {
		if InSubnets(netip.MustParseAddr(addr), own) != want {
			t.Errorf("%s: want %v", addr, want)
		}
	}
}

func TestState(t *testing.T) {
	dir := t.TempDir()
	s, err := LoadState(dir)
	if err != nil || s.Mode != ModeDisabled {
		t.Fatalf("%v %+v", err, s)
	}
	s.Mode, s.Peer = ModeClustered, &Member{UUID: "u", Name: "gw2", Addresses: []string{"10.0.0.2"}}
	if err := SaveState(dir, s); err != nil {
		t.Fatal(err)
	}
	if again, err := LoadState(dir); err != nil || again.Mode != ModeClustered || again.Peer.Name != "gw2" {
		t.Fatalf("%v %+v", err, again)
	}
}

// callTo is Call against an address with a port of the test's choosing.
func callTo(addr net.Addr, own tls.Certificate, ca *x509.Certificate, peerUUID string, giveCAKey bool, root Root) (Info, error) {
	info, _, err := visit(addr, own, ca, peerUUID, giveCAKey, root)
	return info, err
}

func visit(addr net.Addr, own tls.Certificate, ca *x509.Certificate, peerUUID string, giveCAKey bool, root Root) (Info, Sync, error) {
	me, err := root.Info()
	if err != nil {
		return Info{}, Sync{}, err
	}
	return callOver(addr.String(), clientConfig(own, ca, peerUUID), me, giveCAKey, root)
}

// cluster makes two gateways that have joined, each answering the other,
// and returns a function for a visit by each.
var statusAddr = map[*gateway]func() ([]byte, bool, error){}

// assetsAddr asks the other member for the pictures a gateway wants.
var assetsAddr = map[*gateway]func() (int, bool, error){}

// usedAddr tells the other member of codes that were used.
var usedAddr = map[*gateway]func(...UsedCode) (bool, error){}

func clustered(t *testing.T) (a, b *gateway, aToB, bToA func() Sync) {
	t.Helper()
	a, b = newGateway(t, "gw1", "correct horse battery"), newGateway(t, "gw2", "correct horse battery")
	pairA, certA, idA := a.keypair(t)
	addr := listen(t, EnrolConfig(pairA), func(c *tls.Conn) { _ = ServeEnrol(c, certA, a) })
	if err := joinTo(addr, JoinCode(certA), b); err != nil {
		t.Fatal(err)
	}
	pairB, _, idB := b.keypair(t)
	addrA := listen(t, ServerConfig(pairA, idA.CA, idB.UUID), func(c *tls.Conn) { _ = Serve(c, a) })
	addrB := listen(t, ServerConfig(pairB, idB.CA, idA.UUID), func(c *tls.Conn) { _ = Serve(c, b) })
	call := func(to net.Addr, own tls.Certificate, ca *x509.Certificate, peer string, root Root) func() Sync {
		return func() Sync {
			t.Helper()
			_, s, err := visit(to, own, ca, peer, false, root)
			if err != nil {
				t.Fatalf("visit: %v", err)
			}
			return s
		}
	}
	// How gateway 1 asks gateway 2 for its status.
	assetsAddr[a] = func() (int, bool, error) {
		me, _ := a.Info()
		wanted, _ := a.AssetsWanted()
		return assetsOver(addrB.String(), clientConfig(pairA, idA.CA, idB.UUID), me, wanted, a)
	}
	usedAddr[a] = func(used ...UsedCode) (bool, error) {
		me, _ := a.Info()
		return usedCodesOver(addrB.String(), clientConfig(pairA, idA.CA, idB.UUID), me, used)
	}
	statusAddr[a] = func() ([]byte, bool, error) {
		me, _ := a.Info()
		return statusOver(addrB.String(), clientConfig(pairA, idA.CA, idB.UUID), me)
	}
	return a, b, call(addrB, pairA, idA.CA, idB.UUID, a), call(addrA, pairB, idB.CA, idA.UUID, b)
}

func TestTheConfigurationFollowsTheMemberThatCommitted(t *testing.T) {
	a, b, aToB, bToA := clustered(t)
	// After the join the new member takes the cluster's configuration in
	// place of its own, whatever its own was (SPEC §8.4 step 11).
	a.text, a.cfg = []byte("the cluster's configuration"), ConfigState{Revision: 7}
	b.text, b.cfg = []byte("what the new member had"), ConfigState{Revision: 3, Adopt: true}
	if s := bToA(); s.Action != ActWait || b.taken != 0 {
		t.Fatalf("the new member's visit: %+v", s)
	}
	if s := aToB(); s.Action != ActPush || s.Result != "applied on gw2" || string(b.text) != "the cluster's configuration" || b.cfg.Revision != 7 || b.cfg.Adopt {
		t.Fatalf("first sync: %+v, gw2 has %q", s, b.text)
	}
	// Both now know they are in step, and a visit sends nothing.
	if a.cfg.Synced != HashOf(a.text) || b.cfg.Synced != HashOf(b.text) {
		t.Fatal("the two do not know that they are in step")
	}
	if s := aToB(); s.Action != ActNone || b.taken != 1 {
		t.Fatalf("in step: %+v", s)
	}
	// A commit on gateway 2 travels to gateway 1 on gateway 2's visit;
	// gateway 1's own visit, if it comes first, waits.
	b.commit("changed on gw2")
	if s := aToB(); s.Action != ActWait || a.taken != 0 {
		t.Fatalf("gw1 visits a member that committed: %+v", s)
	}
	if s := bToA(); s.Action != ActPush || string(a.text) != "changed on gw2" || a.cfg.Revision != 8 || a.taken != 1 {
		t.Fatalf("gw2 sends its commit: %+v", s)
	}
	// And the other way.
	a.commit("changed on gw1")
	if s := aToB(); s.Action != ActPush || string(b.text) != "changed on gw1" || b.cfg.Revision != 9 {
		t.Fatalf("%+v", s)
	}
}

func TestBothCommittedWhileApart(t *testing.T) {
	a, b, aToB, bToA := clustered(t)
	a.text, b.text = []byte("same"), []byte("same")
	a.cfg, b.cfg = ConfigState{Revision: 4, Synced: HashOf(a.text)}, ConfigState{Revision: 4, Synced: HashOf(b.text)}
	a.commit("gw1's change")
	b.commit("gw2's change")
	// Neither sends: nothing is merged, an admin chooses (D68).
	if s := aToB(); s.Action != ActConflict || s.Revision != 5 {
		t.Fatalf("%+v", s)
	}
	if s := bToA(); s.Action != ActConflict || a.taken+b.taken != 0 {
		t.Fatalf("%+v", s)
	}
	// The admin keeps gateway 1's: it sends, and gateway 2 takes it
	// although it had a commit of its own.
	a.cfg.Force = true
	a.cfg.Revision = 6
	if s := bToA(); s.Action != ActWait {
		t.Fatalf("gw2 visits the member whose configuration was chosen: %+v", s)
	}
	if s := aToB(); s.Action != ActPush || string(b.text) != "gw1's change" || b.cfg.Revision != 6 || a.cfg.Force {
		t.Fatalf("%+v, gw2 has %q", s, b.text)
	}
	if s := bToA(); s.Action != ActNone {
		t.Fatalf("after the choice: %+v", s)
	}
	// The other choice, on a new parting: gateway 1's admin takes gateway 2's.
	a.commit("gw1 again")
	b.commit("gw2 again")
	a.cfg.Adopt = true
	if s := aToB(); s.Action != ActWait {
		t.Fatalf("%+v", s)
	}
	// What replaces gateway 1's configuration has a number neither used.
	if s := bToA(); s.Action != ActPush || string(a.text) != "gw2 again" || a.cfg.Revision != 8 || b.cfg.Revision != 8 {
		t.Fatalf("%+v, gw1 has %q at revision %d", s, a.text, a.cfg.Revision)
	}
}

func TestAMemberThatWillNotTakeAConfiguration(t *testing.T) {
	a, b, aToB, _ := clustered(t)
	a.text, b.text = []byte("same"), []byte("same")
	a.cfg, b.cfg = ConfigState{Revision: 1, Synced: HashOf(a.text)}, ConfigState{Revision: 1, Synced: HashOf(b.text)}
	a.commit("needs a label gw2 does not have")
	b.refuse = "label OUT-0002 has no interface on this gateway"
	// The visit succeeds: the other member answered, and said why not.
	s := aToB()
	if s.Action != ActPush || !strings.Contains(s.Result, "label OUT-0002 has no interface on this gateway") || string(b.text) != "same" {
		t.Fatalf("%+v", s)
	}
	// It is not recorded as in step, so the next visit tries again.
	if a.cfg.Synced == HashOf(a.text) {
		t.Error("a configuration that was refused counts as in step")
	}
	b.refuse = ""
	if s := aToB(); s.Result != "applied on gw2" || string(b.text) != "needs a label gw2 does not have" {
		t.Fatalf("%+v", s)
	}
}

func TestWhoSends(t *testing.T) {
	st := func(hash, synced string, flags ...string) ConfigState {
		c := ConfigState{Hash: hash, Synced: synced}
		for _, f := range flags {
			c.Adopt, c.Force = c.Adopt || f == "adopt", c.Force || f == "force"
		}
		return c
	}
	for name, tc := range map[string]struct {
		me, peer ConfigState
		want     string
	}{
		"the same":                       {st("a", "a"), st("a", "x"), ActNone},
		"I committed":                    {st("b", "a"), st("a", "a"), ActPush},
		"the other committed":            {st("a", "a"), st("b", "a"), ActWait},
		"both committed":                 {st("b", "a"), st("c", "a"), ActConflict},
		"neither, yet different":         {st("a", "a"), st("b", "b"), ActConflict},
		"the other is new":               {st("a", ""), st("z", "", "adopt"), ActPush},
		"I am new":                       {st("z", "", "adopt"), st("a", ""), ActWait},
		"mine was chosen":                {st("b", "a", "force"), st("c", "a"), ActPush},
		"the other's was chosen":         {st("b", "a"), st("c", "a", "force"), ActWait},
		"I chose the other's":            {st("b", "a", "adopt"), st("c", "a"), ActWait},
		"the other's admin chose mine":   {st("b", "a"), st("c", "a", "adopt"), ActPush},
		"just formed, never in step yet": {st("a", ""), st("a", ""), ActNone},
	} {
		if got := SyncAction(tc.me, tc.peer); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

func TestTheLengthOfTheOneTimePassword(t *testing.T) {
	for pw, ok := range map[string]bool{
		"1234567":               false, // 7
		"12345678":              true,  // 8
		strings.Repeat("a", 32): true,
		strings.Repeat("a", 33): false,
		"":                      false,
		// Characters are counted, not bytes: eight of these are sixteen bytes.
		"éééééééé":              true,
		strings.Repeat("é", 32): true,
		strings.Repeat("é", 33): false,
	} {
		if err := PasswordOK(pw); (err == nil) != ok {
			t.Errorf("%q (%d characters): %v", pw, len([]rune(pw)), err)
		}
	}
	if err := PasswordOK("short"); err == nil || !strings.Contains(err.Error(), "8 to 32 characters. This password has 5") {
		t.Errorf("%v", err)
	}
}

func TestThePKIFollowsTheMemberThatChangedIt(t *testing.T) {
	a, b, aToB, bToA := clustered(t)
	// Two members with no certificates have nothing to send.
	if s := aToB(); s.PKIAction != ActNone || b.pkiTaken != 0 {
		t.Fatalf("%+v", s)
	}
	// A certificate issued on gateway 1, and a commit that names it: the
	// PKI arrives before the configuration, in one visit.
	a.text, b.text = []byte("same"), []byte("same")
	a.cfg, b.cfg = ConfigState{Revision: 1, Synced: HashOf(a.text)}, ConfigState{Revision: 1, Synced: HashOf(b.text)}
	a.issue("store/x509/site-a.pem", "certificate")
	a.issue("store/private/site-a.pem", "key")
	a.commit("a VPN Connection with certificate site-a")
	if s := bToA(); s.PKIAction != ActWait || s.Action != ActWait {
		t.Fatalf("gw2's visit: %+v", s)
	}
	s := aToB()
	if s.PKIAction != ActPush || s.PKIResult != "taken on gw2" || s.PKIRevision != 2 || s.Action != ActPush {
		t.Fatalf("%+v", s)
	}
	if string(b.files["store/private/site-a.pem"]) != "key" || strings.Join(b.order, ",") != "PKI,configuration" {
		t.Fatalf("gw2 has %v, arrived as %v", b.files, b.order)
	}
	if s := bToA(); s.PKIAction != ActNone || s.Action != ActNone || a.pkiTaken != 0 {
		t.Fatalf("%+v", s)
	}
	// Now gateway 2 imports one: it travels the other way, with the next number.
	b.issue("store/x509ca/partner.pem", "a trusted CA")
	if s := bToA(); s.PKIAction != ActPush || a.pki.Revision != 3 || len(a.files) != 3 {
		t.Fatalf("%+v, gw1 has %v", s, a.files)
	}
	// Both changed while apart: nothing is sent until an admin chooses,
	// and the configuration is not held up by it.
	a.issue("store/x509/one.pem", "1")
	b.issue("store/x509/two.pem", "2")
	a.commit("an unrelated change")
	if s := aToB(); s.PKIAction != ActConflict || s.Action != ActPush || s.Result != "applied on gw2" || b.pkiTaken != 1 {
		t.Fatalf("%+v", s)
	}
	b.pki.Adopt = true
	if s := aToB(); s.PKIAction != ActPush || string(b.files["store/x509/one.pem"]) != "1" || b.files["store/x509/two.pem"] != nil || b.pki.Adopt {
		t.Fatalf("%+v, gw2 has %v", s, b.files)
	}
}

func TestAMemberThatWillNotTakeAPKI(t *testing.T) {
	a, b, aToB, _ := clustered(t)
	a.text, b.text = []byte("same"), []byte("same")
	a.cfg, b.cfg = ConfigState{Revision: 1, Synced: HashOf(a.text)}, ConfigState{Revision: 1, Synced: HashOf(b.text)}
	a.issue("store/x509/site-a.pem", "certificate")
	a.commit("a change")
	b.pkiRefuse = "a commit on this member still waits to be confirmed"
	// The other member answered and said why not; the configuration is
	// offered all the same, and the PKI again at the next visit.
	s := aToB()
	if s.PKIAction != ActPush || !strings.Contains(s.PKIResult, "still waits to be confirmed") || s.Action != ActPush || s.Result != "applied on gw2" {
		t.Fatalf("%+v", s)
	}
	if a.pki.Synced == PKIHash(a.files) {
		t.Fatal("gw1 thinks the two hold the same PKI")
	}
	b.pkiRefuse = ""
	if s := aToB(); s.PKIAction != ActPush || s.PKIResult != "taken on gw2" || len(b.files) != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestTheAccountsFollowTheMemberThatChangedThem(t *testing.T) {
	a, b, aToB, bToA := clustered(t)
	a.text, b.text = []byte("same"), []byte("same")
	a.cfg, b.cfg = ConfigState{Revision: 1, Synced: HashOf(a.text)}, ConfigState{Revision: 1, Synced: HashOf(b.text)}
	// While one member does not know its accounts, nothing is compared.
	a.accounts, a.acc = []byte(`[alice]`), &ConfigState{Revision: 3}
	if s := aToB(); s.AccountsAction != "" || b.accounts != nil {
		t.Fatalf("%+v", s)
	}
	// The new member takes the cluster's accounts in place of its own.
	b.accounts, b.acc = []byte(`[bob]`), &ConfigState{Revision: 1, Adopt: true}
	if s := bToA(); s.AccountsAction != ActWait {
		t.Fatalf("%+v", s)
	}
	if s := aToB(); s.AccountsAction != ActPush || s.AccountsResult != "taken on gw2" || string(b.accounts) != `[alice]` || b.acc.Revision != 3 {
		t.Fatalf("%+v, gw2 has %s", s, b.accounts)
	}
	if s := bToA(); s.AccountsAction != ActNone {
		t.Fatalf("%+v", s)
	}
	// An account made on gateway 2 travels back with the next number.
	b.accounts = []byte(`[alice carol]`)
	b.acc.Revision++
	if s := bToA(); s.AccountsAction != ActPush || string(a.accounts) != `[alice carol]` || a.acc.Revision != 4 {
		t.Fatalf("%+v", s)
	}
	// Both changed while apart: an admin chooses; the rest is not held up.
	a.accounts, b.accounts = []byte(`[alice carol dave]`), []byte(`[alice]`)
	a.acc.Revision++
	b.acc.Revision++
	a.commit("an unrelated change")
	if s := aToB(); s.AccountsAction != ActConflict || s.Action != ActPush || s.Result != "applied on gw2" {
		t.Fatalf("%+v", s)
	}
	a.acc.Force = true
	if s := aToB(); s.AccountsAction != ActPush || string(b.accounts) != `[alice carol dave]` || b.acc.Revision != 6 || a.acc.Force {
		t.Fatalf("%+v, gw2 has %s at %d", s, b.accounts, b.acc.Revision)
	}
}

// The SSH keys travel with the accounts once both members know them. Until
// then the accounts go as they always have, whatever keys the newer member
// has; the first time both do, each adds the other's (D362).
func TestTheKeysOfAMixedCluster(t *testing.T) {
	a, b, aToB, bToA := clustered(t)
	a.text, b.text = []byte("same"), []byte("same")
	a.cfg, b.cfg = ConfigState{Revision: 1, Synced: HashOf(a.text)}, ConfigState{Revision: 1, Synced: HashOf(b.text)}
	a.accounts, b.accounts = []byte(`[alice bob]`), []byte(`[alice bob]`)
	in := HashOf(a.accounts)
	// gw1 is upgraded and has a key; gw2 runs 1.11 still.
	a.acc, b.acc = &ConfigState{Revision: 7, Synced: in}, &ConfigState{Revision: 7, Synced: in}
	a.full, a.keys = &ConfigState{Revision: 7}, "k"
	for _, visit := range []func() Sync{aToB, bToA} {
		if s := visit(); s.AccountsAction != ActNone {
			t.Fatalf("a key on the newer member alone: %+v", s)
		}
	}
	// A change on either side still reaches the other.
	b.accounts = []byte(`[alice bob carol]`)
	b.acc.Revision++
	if s := bToA(); s.AccountsAction != ActPush || s.AccountsResult != "taken on gw1" || string(a.accounts) != `[alice bob carol]` || a.keys != "k" {
		t.Fatalf("from 1.11: %+v, keys %q", s, a.keys)
	}
	a.accounts = []byte(`[alice bob]`)
	a.acc.Revision++
	if s := aToB(); s.AccountsAction != ActPush || s.AccountsResult != "taken on gw2" || string(b.accounts) != `[alice bob]` {
		t.Fatalf("to 1.11: %+v", s)
	}
	// gw2 is upgraded too, with a key of its own from its home directory.
	b.full, b.keys = &ConfigState{Revision: 9}, "m"
	if s := aToB(); s.AccountsAction != ActPush || s.AccountsResult != "taken on gw2" || b.keys != "km" || a.keys != "k" {
		t.Fatalf("the first time both know keys: %+v, gw2 has %q", s, b.keys)
	}
	if s := bToA(); s.AccountsAction != ActPush || a.keys != "km" {
		t.Fatalf("the rest comes back: %+v, gw1 has %q", s, a.keys)
	}
	for _, visit := range []func() Sync{aToB, bToA} {
		if s := visit(); s.AccountsAction != ActNone {
			t.Fatalf("not in step: %+v", s)
		}
	}
	// From now on a key that is removed is removed on both.
	a.keys = "m"
	a.full.Revision++
	if s := bToA(); s.AccountsAction != ActWait {
		t.Fatalf("%+v", s)
	}
	if s := aToB(); s.AccountsAction != ActPush || b.keys != "m" {
		t.Fatalf("a removed key: %+v, gw2 has %q", s, b.keys)
	}
	// Both changed their keys while apart: they are put together, and nobody
	// has to choose (D364).
	a.keys, b.keys = "a", "b"
	a.full.Revision++
	b.full.Revision++
	if s := aToB(); s.AccountsAction != ActPush || !strings.Contains(b.keys, "a") || !strings.Contains(b.keys, "b") {
		t.Fatalf("%+v, gw2 has %q", s, b.keys)
	}
	if s := bToA(); s.AccountsAction != ActPush || a.keys != b.keys {
		t.Fatalf("%+v, gw1 has %q, gw2 %q", s, a.keys, b.keys)
	}
	// Both changed the accounts: an admin chooses, and the keys go with them.
	a.accounts, b.accounts = []byte(`[alice]`), []byte(`[bob]`)
	a.keys, b.keys = "", "mx"
	for _, st := range []*ConfigState{a.acc, a.full, b.acc, b.full} {
		st.Revision++
	}
	if s := aToB(); s.AccountsAction != ActConflict || b.keys != "mx" {
		t.Fatalf("%+v", s)
	}
	b.full.Force = true
	if s := bToA(); s.AccountsAction != ActPush || a.keys != "mx" {
		t.Fatalf("%+v, gw1 has %q", s, a.keys)
	}
}

// A member that joins takes the cluster's accounts with their keys and
// keeps none of its own (D362).
func TestANewMemberKeepsNoKeys(t *testing.T) {
	a, b, aToB, bToA := clustered(t)
	a.text, b.text = []byte("same"), []byte("same")
	a.cfg, b.cfg = ConfigState{Revision: 1, Synced: HashOf(a.text)}, ConfigState{Revision: 1, Synced: HashOf(b.text)}
	a.accounts, b.accounts = []byte(`[admin]`), []byte(`[admin of gw2]`)
	a.acc, a.full, a.keys = &ConfigState{Revision: 2}, &ConfigState{Revision: 2}, ""
	b.acc, b.full, b.keys = &ConfigState{Revision: 5, Adopt: true}, &ConfigState{Revision: 5, Adopt: true}, "x"
	if s := bToA(); s.AccountsAction != ActWait {
		t.Fatalf("%+v", s)
	}
	if s := aToB(); s.AccountsAction != ActPush || b.keys != "" || string(b.accounts) != `[admin]` {
		t.Fatalf("%+v, gw2 has %s with %q", s, b.accounts, b.keys)
	}
}

func TestOneMemberAsksTheOtherForItsStatus(t *testing.T) {
	a, b, _, _ := clustered(t)
	ask := statusAddr[a]
	got, answered, err := ask()
	if err != nil || !answered || string(got) != `{"name":"gw2","tunnels":3}` {
		t.Fatalf("%s %v %v", got, answered, err)
	}
	// Asking changes nothing about the configuration, the PKI or the accounts.
	if b.taken != 0 || b.pkiTaken != 0 || len(b.order) != 0 {
		t.Fatalf("a status question changed the other member: %+v", b.order)
	}
	// A member that cannot say: it answered, and the reason comes back.
	b.refuse = "the IKE daemon does not answer"
	if _, answered, err := ask(); err == nil || !answered || !strings.Contains(err.Error(), "the IKE daemon does not answer") {
		t.Fatalf("%v %v", answered, err)
	}
	// A member of another release answers all the same (D276).
	b.refuse, b.release = "", "2.0.0"
	if got, answered, err := ask(); err != nil || !answered || string(got) != `{"name":"gw2","tunnels":3}` {
		t.Fatalf("a member of another release: %s %v %v", got, answered, err)
	}
}

// F32 (D363): a code that was used goes to the other member by itself,
// without the accounts; a member of a release before 1.12, which would
// refuse the message, is sent none, and that is no failure.
func TestAUsedCodeIsToldToTheOtherMember(t *testing.T) {
	a, b, aToB, _ := clustered(t)
	tell := usedAddr[a]
	if answered, err := tell(UsedCode{Name: "alice", Step: 7}); err != nil || !answered || len(b.used) != 0 {
		t.Fatalf("to a member that does not know it: %v %v %v", answered, err, b.used)
	}
	b.takesUsed = true
	if answered, err := tell(UsedCode{Name: "alice", Step: 7}, UsedCode{Name: "bob", Step: 8}); err != nil || !answered || fmt.Sprint(b.used) != "[{alice  7} {bob  8}]" {
		t.Fatalf("%v %v %v", answered, err, b.used)
	}
	if b.taken != 0 || b.pkiTaken != 0 || len(b.order) != 0 {
		t.Errorf("more than that travelled: %v", b.order)
	}
	b.refuse = "not now"
	if answered, err := tell(UsedCode{Name: "alice", Step: 9}); err == nil || !answered || !strings.Contains(err.Error(), "not now") {
		t.Errorf("a refusal: %v %v", answered, err)
	}
	b.refuse = ""
	if answered, err := tell(make([]UsedCode, MaxUsedCodes+1)...); err == nil || !answered {
		t.Errorf("too many at once were taken: %v %v", answered, err)
	}
	// The members talk on as before.
	if s := aToB(); s.Action == ActConflict {
		t.Errorf("%+v", s)
	}
}

// The members of a cluster are upgraded one after the other and talk in
// between (D276): what both releases know is kept in step, and what the
// older one cannot take is said with the reason.
func TestMembersOfDifferentReleases(t *testing.T) {
	a, b, aToB, _ := clustered(t)
	a.text, b.text = []byte("same"), []byte("same")
	a.cfg, b.cfg = ConfigState{Revision: 1, Synced: HashOf(a.text)}, ConfigState{Revision: 1, Synced: HashOf(b.text)}
	a.release = "1.3.0"
	a.commit("a change both releases know")
	if s := aToB(); s.Action != ActPush || s.Result != "applied on gw2" || string(b.text) != "a change both releases know" {
		t.Fatalf("%+v", s)
	}
	a.commit("a setting of 1.3.0")
	b.refuse = "field new_setting not found"
	s := aToB()
	if !strings.Contains(s.Result, "field new_setting not found") || !strings.Contains(s.Result, "different releases (1.3.0 here, 1.0.0 there)") {
		t.Fatalf("%+v", s)
	}
	if string(b.text) != "a change both releases know" || a.cfg.Synced == HashOf(a.text) {
		t.Error("a configuration that was refused was taken, or counts as in step")
	}
	// The other member is upgraded: the next visit brings it.
	b.refuse, b.release = "", "1.3.0"
	if s := aToB(); s.Result != "applied on gw2" || string(b.text) != "a setting of 1.3.0" {
		t.Fatalf("%+v", s)
	}
}

// A message with a field this release does not know is read all the same.
func TestAnUnknownFieldIsPassedOver(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		_, _ = c1.Write([]byte(`{"kind":"hello","channel":1,"of_a_later_release":{"x":1},"info":{"release":"9.0.0","later":true}}` + "\n"))
	}()
	m, err := newLink(c2).read(kindHello)
	if err != nil || m.Info == nil || m.Info.Release != "9.0.0" {
		t.Fatalf("%+v %v", m, err)
	}
}

// A member fetches from the other the pictures of the login page that its
// configuration names and it does not have (D241).
func TestAMemberFetchesThePicturesItLacks(t *testing.T) {
	a, b, _, _ := clustered(t)
	b.pictures = map[string][]byte{"aa": []byte("the logo"), "bb": []byte("the background")}
	a.wants = []string{"aa", "cc", "bb"}
	n, answered, err := assetsAddr[a]()
	if err != nil || !answered || n != 2 {
		t.Fatalf("%d %v %v", n, answered, err)
	}
	// What the other member does not have is passed over, and the rest comes.
	if string(a.pictures["aa"]) != "the logo" || string(a.pictures["bb"]) != "the background" || a.pictures["cc"] != nil {
		t.Errorf("the pictures here: %q", a.pictures)
	}
	// Nothing else of the other member was touched, and what is here is not asked for again.
	if b.taken != 0 || b.pkiTaken != 0 || len(b.order) != 0 {
		t.Errorf("a question for pictures changed the other member: %+v", b.order)
	}
	if w, _ := a.AssetsWanted(); len(w) != 1 || w[0] != "cc" {
		t.Errorf("still wanted: %q", w)
	}
}

// A refusal must never read as a success. The members, vgw and the web
// interface count a result that starts with "applied" (configuration) or
// "taken" (certificates, accounts) as taken; a member that refuses with a
// reason that starts so (it applied the configuration but could not
// store it) was counted as one that took it.
func TestARefusalNeverReadsAsTaken(t *testing.T) {
	for _, reason := range []string{
		"applied on gw2, but it could not be stored: disk full",
		"taken on gw2, but it could not be stored",
		"Applied, but not stored",
		"it has problems on gw2",
	} {
		for _, rel := range [][2]string{{"", ""}, {"1.12.1", "1.12.0"}} {
			got := notTaken(Info{Release: rel[0]}, Info{Release: rel[1]}, reason)
			low := strings.ToLower(got)
			if strings.HasPrefix(low, "applied") || strings.HasPrefix(low, "taken") {
				t.Errorf("refusal %q is reported as %q, which reads as taken", reason, got)
			}
			if !strings.Contains(got, reason) {
				t.Errorf("refusal %q is reported as %q, without its reason", reason, got)
			}
		}
	}
}
