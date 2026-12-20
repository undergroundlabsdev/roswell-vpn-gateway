// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	mrand "math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/api"
	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/sshkey"
)

// The SSH keys of a cluster with the account store and the API server
// themselves on both members (D364): whatever the members did before, and in
// whichever order they visit each other, they end with the same keys, no
// admin has to choose, and no key is lost that nobody removed.

// gate is one member.
type gate struct {
	t     *testing.T
	a     *accountsSync
	c     *clusterCtl
	store *accounts.Store
	srv   *api.Server
	now   time.Time
	// old: it runs a release before 1.12 now, which knows nothing of keys.
	old bool
}

func newKey(t *testing.T, comment string) sshkey.Key {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var b []byte
	for _, part := range [][]byte{[]byte("ssh-ed25519"), pub} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(part)))
		b = append(b, part...)
	}
	k, err := sshkey.Parse("ssh-ed25519 " + base64.StdEncoding.EncodeToString(b) + " " + comment)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// newPair are two members with the same accounts, admin and bob, in step as
// members of 1.11 are, and no key yet.
func newPair(t *testing.T) (x, y *gate) {
	t.Helper()
	out := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(out) })
	var made []*gate
	for i := 0; i < 2; i++ {
		st, err := accounts.Open(filepath.Join(t.TempDir(), "a.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		g := &gate{t: t, store: st, now: time.Unix(1700000000+int64(i), 0)}
		st.Iterations = 10
		st.Now = func() time.Time { return g.now }
		d := &daemon{lx: &platform.Linux{SysRoot: t.TempDir(), StateDir: t.TempDir()}, ctx: context.Background()}
		g.c = &clusterCtl{d: d}
		d.cluster = g.c
		if err := cluster.SaveState(d.lx.StateDir, &cluster.State{Mode: cluster.ModeClustered}); err != nil {
			t.Fatal(err)
		}
		g.a = newAccountsSync(d)
		d.accounts = g.a
		g.a.logins.busy = true // the Linux accounts are not this test's
		g.srv = &api.Server{Accounts: st, Backend: func(r control.Request) (*control.Response, error) {
			resp := g.a.fromAPI(r)
			return &resp, nil
		}}
		made = append(made, g)
	}
	x, y = made[0], made[1]
	for _, n := range []string{"admin", "bob"} {
		if err := x.store.Create(n, accounts.RoleSuperuser, "a-password-of-"+n); err != nil {
			t.Fatal(err)
		}
	}
	data, _, err := x.store.Export()
	if err == nil {
		_, err = y.store.Import(data)
	}
	if err != nil {
		t.Fatal(err)
	}
	x.sync()
	y.sync()
	x.old, y.old = true, true
	if got := visits(x, y); got != cluster.ActNone {
		t.Fatalf("to begin with: %s", got)
	}
	visits(y, x)
	x.old, y.old = false, false
	return x, y
}

// sync is one exchange of the API server with vgwd.
func (g *gate) sync() {
	g.t.Helper()
	if _, err := g.srv.AccountsSync(); err != nil {
		g.t.Fatal(err)
	}
}

func (g *gate) add(account string, k sshkey.Key) {
	g.t.Helper()
	g.now = g.now.Add(7 * time.Second)
	if err := g.store.AddKey(account, k); err != nil {
		g.t.Fatal(err)
	}
	g.sync()
}

func (g *gate) remove(account string, k sshkey.Key) {
	g.t.Helper()
	if _, err := g.store.DeleteKey(account, k.Fingerprint()); err != nil {
		g.t.Fatal(err)
	}
	g.sync()
}

// keys are the comments of an account's keys.
func (g *gate) keys(account string) string {
	g.t.Helper()
	ks, err := g.store.Keys(account)
	if err != nil {
		g.t.Fatal(err)
	}
	var out []string
	for _, k := range ks {
		out = append(out, k.Comment)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// asOld leaves the records alone that a release before 1.12 does not know.
func (g *gate) asOld(f func()) {
	if !g.old {
		f()
		return
	}
	kept := map[string][]byte{}
	for _, n := range []string{"accounts-keys-sync.json"} {
		p := filepath.Join(g.a.d.lx.StateDir, n)
		if b, err := os.ReadFile(p); err == nil {
			kept[p] = b
		} else {
			kept[p] = nil
		}
	}
	f()
	for p, b := range kept {
		if b == nil {
			_ = os.Remove(p)
		} else if err := os.WriteFile(p, b, 0o600); err != nil {
			g.t.Fatal(err)
		}
	}
}

// visiting is a visit in its steps, as cluster.Call takes them.
type visiting struct {
	from, to *gate
	withKeys bool
	action   string
	hash     string
	b        cluster.AccountsBundle
	result   string
}

func (g *gate) info() cluster.Info {
	i := cluster.Info{Accounts: g.a.state(false)}
	if !g.old {
		i.AccountsKeys = g.a.state(true)
	}
	return i
}

// hello: each member says what it has.
func hello(from, to *gate) *visiting {
	v := &visiting{from: from, to: to}
	me, peer := from.info(), to.info()
	action, mine, theirs, merge := cluster.AccountsAction(me, peer)
	v.action, v.withKeys, v.hash = action, mine == me.AccountsKeys, mine.Hash
	// As the status has it, for an admin who chooses.
	for g, p := range map[*gate]cluster.Info{from: peer, to: me} {
		g.c.seen.ok, g.c.seen.accountsKeys, g.c.seen.sync.AccountsAction = true, p.AccountsKeys != nil, action
	}
	if action != cluster.ActPush {
		return v
	}
	from.asOld(func() {
		var err error
		atLeast := 0
		if theirs.Revision >= mine.Revision {
			atLeast = theirs.Revision + 1
		}
		if v.b, err = from.a.out(atLeast, v.withKeys); err != nil {
			from.t.Fatal(err)
		}
	})
	v.b.Merge = merge
	return v
}

// deliver: what the visitor sends arrives, and is taken or refused.
func (v *visiting) deliver() {
	if v.action != cluster.ActPush {
		return
	}
	v.to.asOld(func() {
		done := make(chan error, 1)
		go func() { _, err := v.to.a.take(v.b); done <- err }()
		for {
			select {
			case err := <-done:
				if v.result = "taken"; err != nil {
					v.result = "refused: " + err.Error()
				}
				return
			default:
				v.to.sync()
			}
		}
	})
}

// done: the visitor hears of it.
func (v *visiting) done() {
	v.from.asOld(func() {
		hash := v.hash
		if v.action == cluster.ActPush {
			hash = v.b.Hash()
		}
		if v.action == cluster.ActNone || v.result == "taken" {
			if err := v.from.a.synced(hash, v.withKeys); err != nil {
				v.from.t.Fatal(err)
			}
		}
	})
}

func visits(from, to *gate) string {
	v := hello(from, to)
	v.deliver()
	v.done()
	if strings.HasPrefix(v.result, "refused") {
		return v.result
	}
	return v.action
}

// settle has the members visit each other until nothing changes.
func settle(t *testing.T, x, y *gate) {
	t.Helper()
	var did []string
	for i := 0; i < 8; i++ {
		a, b := visits(x, y), visits(y, x)
		did = append(did, a, b)
		if a == cluster.ActConflict || b == cluster.ActConflict {
			t.Fatalf("an admin would have to choose: %v", did)
		}
		if a == cluster.ActNone && b == cluster.ActNone {
			kx, _ := x.store.ExportKeys()
			ky, _ := y.store.ExportKeys()
			if !bytes.Equal(kx, ky) {
				t.Fatalf("in step with different keys:\n%s\n%s", kx, ky)
			}
			return
		}
	}
	t.Fatalf("not in step: %v", did)
}

// The second member is upgraded; both took a key over from the home
// directory of admin, the same one or not, each at its own time and under a
// name of its own. One visits first, or both at once.
func TestTheKeysOfBothMembersAfterTheUpgrade(t *testing.T) {
	at := map[string]func(x, y *gate){
		"one first": func(x, y *gate) { visits(x, y) },
		"the other": func(x, y *gate) { visits(y, x) },
		"both at once": func(x, y *gate) {
			v, w := hello(x, y), hello(y, x)
			v.deliver()
			w.deliver()
			w.done()
			v.done()
		},
		"both, the answers lost": func(x, y *gate) {
			v, w := hello(x, y), hello(y, x)
			v.deliver()
			w.deliver()
		},
		"one, the answer lost": func(x, y *gate) { hello(x, y).deliver() },
	}
	for when, first := range at {
		x, y := newPair(t)
		same := newKey(t, "laptop")
		x.add("admin", same)
		same.Comment = "admin@laptop"
		y.add("admin", same)
		x.add("bob", newKey(t, "x"))
		y.add("bob", newKey(t, "y"))
		first(x, y)
		settle(t, x, y)
		if got := x.keys("admin"); got != "admin@laptop" { // the later name
			t.Errorf("%s: admin has %q", when, got)
		}
		if got := x.keys("bob"); got != "x y" {
			t.Errorf("%s: bob has %q", when, got)
		}
		// From now on what one removes is removed, by whichever.
		x.remove("admin", same)
		settle(t, x, y)
		if got := y.keys("admin"); got != "" {
			t.Errorf("%s: removed, and there: %q", when, got)
		}
	}
}

// What an admin chose while the other member knew of no keys was about the
// accounts alone: it takes no key away when that member is upgraded.
func TestAChoiceWhileTheOtherMemberKnowsNoKeys(t *testing.T) {
	for _, keep := range []string{"mine", "theirs"} {
		for _, when := range []string{"before the upgrade", "after it"} {
			x, y := newPair(t)
			x.old = true
			y.add("admin", newKey(t, "y1"))
			y.add("bob", newKey(t, "y2"))
			// Both change the accounts: a conflict, and an admin chooses.
			if err := x.store.SetTheme("bob", "dusk"); err != nil {
				t.Fatal(err)
			}
			if err := y.store.SetTheme("bob", "forest"); err != nil {
				t.Fatal(err)
			}
			x.sync()
			y.sync()
			if got := visits(y, x); got != cluster.ActConflict {
				t.Fatalf("%s", got)
			}
			if r := y.c.fromAdmin(control.Request{Op: control.OpCluster, Sub: "resolve", Text: fmt.Sprintf(`{"keep":%q}`, keep)}); !r.OK {
				t.Fatal(r.Error)
			}
			if when == "before the upgrade" {
				visits(y, x)
				visits(x, y)
				y.add("admin", newKey(t, "y3"))
			} else {
				y.add("admin", newKey(t, "y3"))
			}
			x.old = false
			x.add("admin", newKey(t, "x1"))
			settle(t, x, y)
			if got := x.keys("admin") + " " + x.keys("bob"); got != "x1 y1 y3 y2" {
				t.Errorf("%s, the choice carried out %s: %s", keep, when, got)
			}
			if want := map[string]string{"mine": "forest", "theirs": "dusk"}[keep]; x.store.Theme("bob") != want || y.store.Theme("bob") != want {
				t.Errorf("%s, %s: the accounts are not the chosen ones", keep, when)
			}
		}
	}
}

// Both change the keys while they cannot reach each other: each change is
// kept, a removal too.
func TestKeysChangedOnBothMembers(t *testing.T) {
	for _, order := range []string{"x", "y", "both"} {
		x, y := newPair(t)
		lost, stays := newKey(t, "lost"), newKey(t, "stays")
		x.add("admin", lost)
		x.add("admin", stays)
		settle(t, x, y)
		x.remove("admin", lost)
		x.add("admin", newKey(t, "x"))
		y.add("admin", newKey(t, "y"))
		switch order {
		case "x":
			visits(x, y)
		case "y":
			visits(y, x)
		default:
			v, w := hello(x, y), hello(y, x)
			w.deliver()
			v.deliver()
			v.done()
			w.done()
		}
		settle(t, x, y)
		if got := y.keys("admin"); got != "stays x y" {
			t.Errorf("%s first: %s", order, got)
		}
	}
}

// A key that is added at the moment the other member's accounts arrive is
// not overwritten by them.
func TestAKeyAddedWhileAccountsArrive(t *testing.T) {
	x, y := newPair(t)
	x.add("admin", newKey(t, "x1"))
	settle(t, x, y)
	x.add("admin", newKey(t, "x2"))
	v := hello(x, y)
	done := make(chan error, 1)
	go func() { _, err := y.a.take(v.b); done <- err }()
	for waiting := false; !waiting; time.Sleep(time.Millisecond) {
		y.a.mu.Lock()
		waiting = y.a.in != nil
		y.a.mu.Unlock()
	}
	y.add("bob", newKey(t, "y1")) // and reports it in the same breath
	for len(done) == 0 {
		y.sync()
	}
	if err := <-done; err == nil {
		v.result = "taken"
	}
	v.done()
	settle(t, x, y)
	if got := x.keys("admin") + " " + x.keys("bob"); got != "x1 x2 y1" {
		t.Errorf("%s", got)
	}
}

// Anything that can happen, in any order: keys added and removed on either
// member, upgrades and the way back, accounts that change, visits that cross
// each other, and answers that are lost.
func TestTheKeysWhateverHappens(t *testing.T) {
	runs := 200
	if testing.Short() {
		runs = 20
	}
	for seed := 0; seed < runs && !t.Failed(); seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			r := mrand.New(mrand.NewSource(int64(seed)))
			x, y := newPair(t)
			pair := []*gate{x, y}
			there, removed := map[string]sshkey.Key{}, map[string]bool{}
			var story []string
			say := func(format string, a ...any) { story = append(story, fmt.Sprintf(format, a...)) }
			name := func(g *gate) string {
				if g == x {
					return "x"
				}
				return "y"
			}
			defer func() {
				if t.Failed() {
					t.Log(strings.Join(story, "\n"))
				}
			}()
			var open []*visiting
			for i := 0; i < 25; i++ {
				g := pair[r.Intn(2)]
				other := x
				if g == x {
					other = y
				}
				switch n := r.Intn(12); {
				case n < 3 && !g.old:
					k := newKey(t, fmt.Sprint("k", i))
					there[k.Comment] = k
					g.add("admin", k)
					say("%s adds %s", name(g), k.Comment)
				case n < 5 && !g.old:
					for _, c := range strings.Fields(g.keys("admin")) {
						g.remove("admin", there[c])
						removed[c] = true
						say("%s removes %s", name(g), c)
						break
					}
				case n == 5:
					g.old = !g.old
					open = nil
					say("%s knows of keys: %v", name(g), !g.old)
				case n == 6:
					// One change of the accounts at a time: two are for an admin
					// to choose, as ever.
					p, q := x.a.state(false), y.a.state(false)
					if p.Hash == q.Hash && len(open) == 0 {
						if err := g.store.SetTheme("bob", accounts.Themes[r.Intn(len(accounts.Themes))]); err != nil {
							t.Fatal(err)
						}
						g.sync()
						say("%s changes the accounts", name(g))
					}
				case n < 10:
					v := hello(g, other)
					say("%s visits: %s, merge %v", name(g), v.action, v.b.Merge)
					if v.action == cluster.ActConflict {
						t.Fatal("an admin would have to choose")
					}
					open = append(open, v)
				}
				// Visits that are open go on, in any order.
				for j := 0; j < len(open); j++ {
					if r.Intn(3) == 0 {
						continue
					}
					v := open[j]
					open = append(open[:j], open[j+1:]...)
					j--
					v.deliver()
					if r.Intn(6) == 0 {
						say("%s's visit: %s, the answer lost", name(v.from), v.result)
						continue
					}
					v.done()
					say("%s's visit: %s", name(v.from), v.result)
				}
			}
			x.old, y.old = false, false
			settle(t, x, y)
			got := " " + x.keys("admin") + " "
			for c := range there {
				switch is := strings.Contains(got, " "+c+" "); {
				case !is && !removed[c]:
					t.Errorf("%s is lost, and nobody removed it", c)
				case is && removed[c]:
					t.Errorf("%s was removed, and is back", c)
				}
			}
		})
	}
}
