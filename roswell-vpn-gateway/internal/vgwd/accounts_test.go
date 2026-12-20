// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"reflect"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/sshkey"
)

// Public keys made for these tests; their private keys were thrown away.
const (
	laptopKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxw alice@laptop"
	deskKey   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJsRgEd92pGkHToTQ4uWyBQpTmYGs6bbfWDZWFqCVrO09c7oLrb91jt3Xp4uTtQ2Scis7/tvEmZvMfV7aXQKJec= bob ecdsa"
)

func sshKey(t *testing.T, line string) sshkey.Key {
	t.Helper()
	k, err := sshkey.Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keysJSON(t *testing.T, of map[string][]string) []byte {
	t.Helper()
	out := []map[string]any{}
	for name, lines := range of {
		for _, l := range lines {
			k := sshKey(t, l)
			out = append(out, map[string]any{"name": name, "key": k.Text(), "comment": k.Comment, "added": 1})
		}
	}
	b, _ := json.Marshal(out)
	return b
}

// linuxStandIn is the machine's side: what is in the home directories, and
// what was put in force.
type linuxStandIn struct {
	home   map[string]platform.HomeKeys
	synced [][]platform.Login
	began  bool
	unread error
}

func (l *linuxStandIn) RulesBegan() bool { return l.began }

func (l *linuxStandIn) KeysUnread() error { return l.unread }

func (l *linuxStandIn) HomeKeysOf(names []string) map[string]platform.HomeKeys {
	out := map[string]platform.HomeKeys{}
	for _, n := range names {
		if h, ok := l.home[n]; ok {
			out[n] = h
		}
	}
	return out
}

func (l *linuxStandIn) SyncLogins(_ context.Context, w []platform.Login) ([]string, error) {
	l.synced, l.began = append(l.synced, w), false
	return nil, nil
}

func TestLoginsOf(t *testing.T) {
	accounts := []byte(`[{"name":"alice","role":"superuser"},{"name":"adam","role":"admin"},{"name":"dora@lab.test","role":"superuser"},{"name":"bob","role":"superuser"}]`)
	got, ok := loginsOf(accounts, keysJSON(t, map[string][]string{"alice": {laptopKey}, "adam": {deskKey}}))
	if !ok || len(got) != 2 || got[0].Name != "alice" || len(got[0].Keys) != 1 || got[0].Keys[0].Comment != "alice@laptop" || got[1].Name != "bob" || len(got[1].Keys) != 0 {
		t.Errorf("%+v %v", got, ok)
	}
	// A key that was removed is none, though it is remembered (D364).
	gone := strings.Replace(string(keysJSON(t, map[string][]string{"alice": {laptopKey}})), `"added":1`, `"added":1,"removed":2`, 1)
	if got, ok := loginsOf(accounts, []byte(gone)); !ok || len(got[0].Keys) != 0 {
		t.Errorf("a removed key lets in: %+v %v", got, ok)
	}
	// What cannot be read changes nothing.
	for _, bad := range []string{`x`, `[{"name":"alice","key":"command=\"x\" ssh-ed25519 AAAA"}]`} {
		if _, ok := loginsOf(accounts, []byte(bad)); ok {
			t.Errorf("taken: %s", bad)
		}
	}
}

// A key that logs the wizard's admin in at the upgrade becomes a key of the
// gateway's account before the gateway's rules apply to it: at no time is
// the admin without both (D362).
func TestHomeKeysAreTakenOverFirst(t *testing.T) {
	lx := &linuxStandIn{home: map[string]platform.HomeKeys{"admin": {Keys: []sshkey.Key{sshKey(t, laptopKey), sshKey(t, deskKey)}, Skipped: []string{"line 3: options"}}}}
	var s loginsSync
	r := control.AccountsReport{Data: []byte(`[{"name":"admin","role":"superuser"},{"name":"gf","role":"superuser"}]`), Keys: keysJSON(t, map[string][]string{"admin": {deskKey}})}
	report := func() (map[string][]string, bool) {
		home, ready := s.report(lx, context.Background(), r)
		s.wg.Wait()
		return home, ready
	}
	if home, ready := report(); home != nil || ready || len(lx.synced) != 0 {
		t.Fatalf("first: %v %v, in force %v", home, ready, lx.synced)
	}
	// The one the account has already is not offered.
	want := map[string][]string{"admin": {laptopKey}}
	for i := 0; i < 2; i++ {
		if home, ready := report(); !reflect.DeepEqual(home, want) || ready || len(lx.synced) != 0 {
			t.Fatalf("offered: %v %v, in force %v", home, ready, lx.synced)
		}
	}
	r.Keys, r.Adopted = keysJSON(t, map[string][]string{"admin": {deskKey, laptopKey}}), []string{"admin"}
	if home, _ := report(); home != nil || len(lx.synced) != 1 || len(lx.synced[0]) != 2 || len(lx.synced[0][0].Keys) != 2 {
		t.Fatalf("stored: %v, in force %+v", home, lx.synced)
	}
	r.Adopted = nil
	if home, ready := report(); home != nil || !ready || len(lx.synced) != 1 {
		t.Fatalf("in force: %v %v %d", home, ready, len(lx.synced))
	}
	// The gateway's rules for SSH begin again while vgwd runs (D364): the home
	// directories are looked at once more.
	lx.began = true
	lx.home["gf"] = platform.HomeKeys{Keys: []sshkey.Key{sshKey(t, laptopKey)}}
	report()
	if home, ready := report(); !reflect.DeepEqual(home, map[string][]string{"gf": {laptopKey}}) || ready || len(lx.synced) != 1 {
		t.Fatalf("the rules begin again: %v %v %d", home, ready, len(lx.synced))
	}
	r.Keys, r.Adopted = keysJSON(t, map[string][]string{"admin": {deskKey, laptopKey}, "gf": {laptopKey}}), []string{"gf"}
	report()
	r.Adopted = nil
	if home, ready := report(); home != nil || !ready || len(lx.synced) != 2 {
		t.Fatalf("in force again: %v %v %d", home, ready, len(lx.synced))
	}
	lx.synced = lx.synced[:1]
	// A key that is removed later is not found in the home directory again.
	r.Keys = keysJSON(t, map[string][]string{"admin": {deskKey}})
	if home, _ := report(); home != nil || len(lx.synced) != 2 || len(lx.synced[1][0].Keys) != 1 {
		t.Fatalf("removed: %v, in force %+v", home, lx.synced)
	}
}

// Accounts without a superuser of the gateway's own are none an admin can
// have left (the last one cannot be deleted): the store was lost and made
// anew, empty. SSH stays as it is for everybody, also when a directory's
// superuser has logged in since (D364).
func TestAnAccountStoreThatWasLost(t *testing.T) {
	var said bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&said)
	for _, lost := range []string{`[]`, `null`, `[{"name":"dora","role":"superuser","source":"ldap"},{"name":"adam","role":"admin"}]`} {
		said.Reset()
		lx := &linuxStandIn{}
		var s loginsSync
		report := func(accounts string, keys map[string][]string) bool {
			_, ready := s.report(lx, context.Background(), control.AccountsReport{Data: []byte(accounts), Keys: keysJSON(t, keys)})
			s.wg.Wait()
			return ready
		}
		for i := 0; i < 3; i++ {
			if ready := report(lost, nil); ready || len(lx.synced) != 0 {
				t.Fatalf("%s: ready %v, in force %+v", lost, ready, lx.synced)
			}
		}
		if n := strings.Count(said.String(), "no superuser"); n != 1 {
			t.Errorf("%s: said %d times:\n%s", lost, n, said.String())
		}
		// The accounts are back.
		report(`[{"name":"admin","role":"superuser"}]`, map[string][]string{"admin": {laptopKey}})
		if len(lx.synced) != 1 || len(lx.synced[0]) != 1 {
			t.Errorf("%s: afterwards %+v", lost, lx.synced)
		}
		if report(lost, nil); len(lx.synced) != 1 {
			t.Errorf("%s: lost while vgwd runs: %+v", lost, lx.synced)
		}
	}
	// A superuser whose name no Linux account can have is one.
	lx, s := &linuxStandIn{}, loginsSync{}
	s.report(lx, context.Background(), control.AccountsReport{Data: []byte(`[{"name":"john.doe","role":"superuser"}]`), Keys: []byte("[]")})
	if s.wg.Wait(); len(lx.synced) != 1 || len(lx.synced[0]) != 0 {
		t.Errorf("%+v", lx.synced)
	}
}

// Why sshd takes none of the keys is told to the API server as long as it
// is so, and said in the log once, and once when it is over (D366).
func TestKeysSshdDoesNotRead(t *testing.T) {
	var said bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&said)
	lx, s := &linuxStandIn{}, loginsSync{}
	if got := s.keysUnread(lx); got != "" || said.Len() != 0 {
		t.Fatalf("all is well: %q\n%s", got, said.String())
	}
	lx.unread = errors.New("sshd takes no keys: chmod go-w /")
	for i := 0; i < 3; i++ {
		if got := s.keysUnread(lx); got != "sshd takes no keys: chmod go-w /" {
			t.Fatalf("%q", got)
		}
	}
	lx.unread = nil
	for i := 0; i < 3; i++ {
		if got := s.keysUnread(lx); got != "" {
			t.Fatalf("put right: %q", got)
		}
	}
	if strings.Count(said.String(), "chmod go-w /") != 1 || strings.Count(said.String(), "again") != 1 {
		t.Errorf("the log:\n%s", said.String())
	}
}

// member is vgwd's side of the accounts on one member, with the API server
// played by its own rules.
type member struct {
	a        *accountsSync
	accounts string
	keys     map[string][]string
	said     control.AccountsReport
}

func newMember(t *testing.T, accounts string, keys map[string][]string) *member {
	t.Helper()
	d := &daemon{lx: &platform.Linux{SysRoot: t.TempDir(), StateDir: t.TempDir()}, ctx: context.Background()}
	d.cluster = &clusterCtl{d: d}
	m := &member{a: newAccountsSync(d), accounts: accounts, keys: keys}
	m.a.logins.busy = true // the Linux accounts are not this test's
	m.report(t)
	return m
}

// report is one exchange with the API server, which stores what it is
// given.
func (m *member) report(t *testing.T) {
	t.Helper()
	for {
		m.said.Data, m.said.Keys, m.said.Count = []byte(m.accounts), keysJSON(t, m.keys), 1
		text, _ := json.Marshal(m.said)
		resp := m.a.fromAPI(control.Request{Text: string(text)})
		var reply control.AccountsReply
		if err := json.Unmarshal([]byte(resp.Text), &reply); err != nil {
			t.Fatal(err)
		}
		m.said = control.AccountsReport{}
		if reply.Take == nil {
			return
		}
		m.said.Took, m.accounts = reply.Revision, string(reply.Take)
		if reply.WithKeys {
			var ks []struct{ Name, Key, Comment string }
			if err := json.Unmarshal(reply.TakeKeys, &ks); err != nil {
				t.Fatal(err)
			}
			old := m.keys
			m.keys = map[string][]string{}
			for _, k := range ks {
				m.keys[k.Name] = append(m.keys[k.Name], strings.TrimSpace(k.Key+" "+k.Comment))
			}
			for n, l := range old {
				for _, k := range l {
					if reply.Merge && !strings.Contains(strings.Join(m.keys[n], "\n"), k) {
						m.keys[n] = append(m.keys[n], k)
					}
				}
			}
		}
	}
}

func (m *member) info(knowsKeys bool) cluster.Info {
	i := cluster.Info{Accounts: m.a.state(false)}
	if knowsKeys {
		i.AccountsKeys = m.a.state(true)
	}
	return i
}

// visit is what cluster.Call does about the accounts.
func visit(t *testing.T, from, to *member, bothKnow bool) string {
	t.Helper()
	action, mine, theirs, merge := cluster.AccountsAction(from.info(true), to.info(bothKnow))
	switch action {
	case cluster.ActNone:
		if err := from.a.synced(mine.Hash, bothKnow); err != nil {
			t.Fatal(err)
		}
	case cluster.ActPush:
		b, err := from.a.out(theirs.Revision+1, bothKnow)
		if err != nil {
			t.Fatal(err)
		}
		b.Merge = merge
		done := make(chan error, 1)
		go func() { _, err := to.a.take(b); done <- err }()
		for len(done) == 0 {
			to.report(t)
		}
		if err := <-done; err != nil {
			return "refused: " + err.Error()
		}
		if err := from.a.synced(b.Hash(), bothKnow); err != nil {
			t.Fatal(err)
		}
	}
	return action
}

// A cluster whose members are upgraded one after the other: the accounts
// stay in step throughout, no key is lost, and nothing is left for an admin
// to choose (D362).
func TestTheAccountsOfAClusterThatIsUpgraded(t *testing.T) {
	const both = `[{"name":"admin","role":"superuser"}]`
	a, b := newMember(t, both, map[string][]string{}), newMember(t, both, map[string][]string{})
	expect := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Fatalf("%s: %s, want %s", what, got, want)
		}
	}
	expect("before", visit(t, a, b, false), cluster.ActNone)
	expect("before", visit(t, b, a, false), cluster.ActNone)
	// The first is upgraded, with a key from its home directory.
	a.keys["admin"] = []string{laptopKey}
	a.report(t)
	expect("the other on 1.11", visit(t, a, b, false), cluster.ActNone)
	a.accounts = `[{"name":"admin","role":"superuser"},{"name":"gf","role":"superuser"}]`
	a.report(t)
	expect("a new account", visit(t, a, b, false), cluster.ActPush)
	expect("in step", visit(t, a, b, false), cluster.ActNone)
	if len(b.keys) != 0 || b.accounts != a.accounts {
		t.Fatalf("the member on 1.11 has %v %s", b.keys, b.accounts)
	}
	// The second is upgraded, with another key.
	b.keys["admin"] = []string{deskKey}
	b.report(t)
	expect("both know keys", visit(t, a, b, true), cluster.ActPush)
	expect("the rest comes back", visit(t, b, a, true), cluster.ActPush)
	expect("in step", visit(t, a, b, true), cluster.ActNone)
	expect("in step", visit(t, b, a, true), cluster.ActNone)
	if len(a.keys["admin"]) != 2 || len(b.keys["admin"]) != 2 {
		t.Fatalf("gw1 %v, gw2 %v", a.keys, b.keys)
	}
	// From now on what one removes is removed.
	b.keys["admin"] = []string{deskKey}
	b.report(t)
	expect("a key removed", visit(t, a, b, true), cluster.ActWait)
	expect("a key removed", visit(t, b, a, true), cluster.ActPush)
	if len(a.keys["admin"]) != 1 {
		t.Fatalf("gw1 %v", a.keys)
	}
	// And the first one on 1.11 again would find the accounts in step.
	expect("back on 1.11", visit(t, b, a, false), cluster.ActNone)
}
