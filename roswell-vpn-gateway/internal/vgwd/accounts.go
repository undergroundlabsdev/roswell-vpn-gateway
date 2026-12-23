// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/sshkey"
	"roswell-vpn-gateway/internal/syncmeta"
)

// accountsSync carries the admin accounts between the API server, which
// holds them, and the cluster channel (SPEC §8.2). vgwd does not read
// them: it keeps what the API server last said they are, offers that to
// the other member, and hands the other member's to the API server, which
// checks and stores them.
//
// They go with their SSH keys, or, to a member of a release before 1.12,
// without (D362): two records of the same accounts, tr of what such a
// member knows of them, full of the whole.
type accountsSync struct {
	d        *daemon
	tr, full *syncmeta.Tracker

	mu    sync.Mutex
	at    time.Time // when the API server last reported
	data  []byte
	keys  []byte
	empty bool
	// in is the other member's accounts on their way to the API server.
	in *accountsIn

	// sent is what was last given to the other member, with its keys.
	sent cluster.AccountsBundle

	logins loginsSync
	used   usedCodes
}

type accountsIn struct {
	cluster.AccountsBundle
	// over is what it was decided on to replace.
	over   string
	handed bool
	done   chan error
}

const (
	// The API server reports every few seconds; older than this, what it
	// said is not offered any more.
	accountsFresh = 20 * time.Second
	// How long the other member is kept waiting for the API server here.
	accountsWait = 8 * time.Second
)

func newAccountsSync(d *daemon) *accountsSync {
	a := &accountsSync{d: d, tr: &syncmeta.Tracker{Path: filepath.Join(d.lx.StateDir, "accounts-sync.json")},
		full: &syncmeta.Tracker{Path: filepath.Join(d.lx.StateDir, "accounts-keys-sync.json")}}
	if err := a.full.Begin(a.tr); err != nil {
		log.Printf("the record of the accounts with their keys: %v", err)
	}
	return a
}

// setAdopt and raise tell the records what is to be done: with withKeys, both
// of them. An admin who chose while the other member knew of no keys chose
// accounts: the keys of the two are put together when it does (D364).
func (a *accountsSync) setAdopt(adopt, withKeys bool) error {
	err := a.tr.SetAdopt(adopt)
	if withKeys {
		err = errors.Join(err, a.full.SetAdopt(adopt))
	}
	return err
}

func (a *accountsSync) raise(n int, withKeys bool) error {
	err := a.tr.Raise(n)
	if withKeys {
		err = errors.Join(err, a.full.Raise(n))
	}
	return err
}

// synced records that both members hold what has this hash.
func (a *accountsSync) synced(hash string, withKeys bool) error {
	if !withKeys {
		// A choice that the other member, on an earlier release, took up
		// without the keys is carried out for these too.
		return errors.Join(a.tr.SetSynced(hash), a.full.Chosen())
	}
	a.mu.Lock()
	data, keys := a.data, a.keys
	if a.sent.WithKeys && a.sent.Hash() == hash {
		data, keys = a.sent.Data, a.sent.Keys // they may have changed since
	}
	a.mu.Unlock()
	err := a.full.SetSynced(hash)
	if cluster.AccountsKeysHash(data, keys) == hash {
		// Without the keys they are in step as well, should the other
		// member go back to an earlier release.
		err = errors.Join(err, a.tr.SetSynced(cluster.HashOf(data)))
	}
	return err
}

// tookNow is what becomes of the records when the API server has stored
// the other member's accounts and reports these now.
func (a *accountsSync) tookNow(in cluster.AccountsBundle, r control.AccountsReport) error {
	plain := cluster.HashOf(r.Data)
	switch {
	case plain != cluster.HashOf(in.Data), in.WithKeys && !in.Merge && cluster.AccountsKeysHash(r.Data, r.Keys) != in.Hash():
		return errors.New("the accounts stored are not the ones that were sent")
	case !in.WithKeys:
		return errors.Join(a.tr.Took(in.Revision, plain), a.full.Chosen())
	}
	// Merged, the keys that are here alone are a change to send back.
	return errors.Join(a.full.Took(in.Revision, in.Hash()), a.tr.Took(in.Revision, plain))
}

// fromAPI takes the API server's report and answers it.
func (a *accountsSync) fromAPI(req control.Request) control.Response {
	if req.Sub == control.UsedCodes {
		b, _ := json.Marshal(a.used.there(time.Now()))
		return control.Response{OK: true, Text: string(b)}
	}
	var r control.AccountsReport
	if err := json.Unmarshal([]byte(req.Text), &r); err != nil {
		return fail("the gateway did not understand the accounts report: %v", err)
	}
	if r.Keys == nil {
		r.Keys = []byte("[]")
	}
	a.used.here(r.UsedCodes, time.Now())
	clustered := a.d.cluster.clustered()
	a.mu.Lock()
	changed := !a.at.IsZero() && !(bytes.Equal(a.data, r.Data) && bytes.Equal(a.keys, r.Keys))
	a.at, a.data, a.keys, a.empty = time.Now(), r.Data, r.Keys, r.Count == 0
	var reply control.AccountsReply
	reply.Clustered = clustered
	if in := a.in; in != nil {
		switch {
		case r.Took == in.Revision && in.handed:
			var err error
			if r.TookError != "" {
				err = errors.New(r.TookError)
			} else {
				err = a.tookNow(in.AccountsBundle, r)
			}
			in.done <- err
			a.in, changed = nil, false
		case !in.handed && in.over != "" && in.over != cluster.AccountsKeysHash(r.Data, r.Keys):
			// Changed here since it was decided: the next visit, which this
			// change brings about, sees both (D364).
			in.done <- errors.New("the accounts of this member changed a moment ago")
			a.in = nil
		case !in.handed:
			in.handed = true
			reply.Take, reply.Revision, reply.WithKeys, reply.TakeKeys, reply.Merge = in.Data, in.Revision, in.WithKeys, in.Keys, in.Merge
		}
	}
	a.mu.Unlock()
	// A change of the accounts goes to the other member now.
	if changed && clustered {
		a.d.cluster.nudge()
	}
	reply.HomeKeys, reply.LoginsReady = a.logins.report(a.d.lx, a.d.ctx, r)
	reply.KeysUnread = a.logins.keysUnread(a.d.lx)
	b, _ := json.Marshal(reply)
	return control.Response{OK: true, Text: string(b)}
}

// state is what this member tells the other about its accounts, with
// their keys or without; nil while the API server has not said, or has
// stopped saying, what they are.
func (a *accountsSync) state(withKeys bool) *cluster.ConfigState {
	tr, hash, empty, fresh := a.record(withKeys)
	if !fresh {
		return nil
	}
	m, err := tr.State(hash, empty)
	if err != nil {
		log.Printf("cluster: the record of the accounts cannot be kept: %v", err)
		return nil
	}
	return &cluster.ConfigState{Revision: m.Revision, Hash: m.Hash, Synced: m.Synced, Adopt: m.Adopt, Force: m.Force}
}

func (a *accountsSync) record(withKeys bool) (tr *syncmeta.Tracker, hash string, empty, fresh bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fresh = time.Since(a.at) < accountsFresh
	if withKeys {
		return a.full, cluster.AccountsKeysHash(a.data, a.keys), a.empty, fresh
	}
	return a.tr, cluster.HashOf(a.data), a.empty, fresh
}

// out returns the accounts to send.
func (a *accountsSync) out(atLeast int, withKeys bool) (cluster.AccountsBundle, error) {
	a.mu.Lock()
	data, keys := a.data, a.keys
	a.mu.Unlock()
	tr, _, empty, fresh := a.record(withKeys)
	if !fresh {
		return cluster.AccountsBundle{}, errors.New("the web service on this member did not tell its accounts yet")
	}
	b := cluster.AccountsBundle{Data: data, WithKeys: withKeys}
	if withKeys {
		b.Keys = keys
	}
	m, err := tr.Out(b.Hash(), empty, atLeast)
	if err != nil {
		return cluster.AccountsBundle{}, err
	}
	b.Revision, b.Force = m.Revision, m.Force
	// The record of the accounts alone goes by the same number, as it does on
	// the member that takes them.
	plain, err := a.tr.Out(cluster.HashOf(data), empty, b.Revision)
	if err != nil {
		return cluster.AccountsBundle{}, err
	}
	// What a member on 1.11 is sent stays as it was.
	if withKeys {
		b.Synced, b.SyncedAccounts, b.ForceAccounts = m.Synced, plain.Synced, plain.Force
		a.mu.Lock()
		a.sent = b
		a.mu.Unlock()
	}
	return b, nil
}

// take hands the other member's accounts to the API server and waits for
// its answer. They are not taken when this member's accounts have changed
// since the two held the same, unless an admin chose. When the keys of both
// are put together, the accounts alone are looked at.
func (a *accountsSync) take(b cluster.AccountsBundle) (string, error) {
	a.mu.Lock()
	in := &accountsIn{over: cluster.AccountsKeysHash(a.data, a.keys), done: make(chan error, 1)}
	a.mu.Unlock()
	st, plain := a.state(b.WithKeys), a.state(false)
	if st == nil || plain == nil {
		return "", errors.New("the web service on this member does not answer")
	}
	forced := st.Adopt || b.Force
	var ok bool
	if b.Merge = b.Merge && !forced; b.Merge {
		forced = plain.Adopt || b.ForceAccounts
		ok = plain.Hash == plain.Synced || plain.Hash == b.SyncedAccounts || plain.Hash == cluster.HashOf(b.Data)
	} else {
		ok = st.Hash == st.Synced || b.WithKeys && b.Synced == st.Hash
	}
	if !ok && !forced {
		return "", errors.New("the accounts of this member changed after the two members had the same accounts. On the Cluster page, select the accounts that stay")
	}
	if forced && !b.Merge {
		in.over = "" // whatever is here goes
	}
	if b.WithKeys && b.Keys == nil {
		b.Keys = []byte("[]")
	}
	in.AccountsBundle = b
	a.mu.Lock()
	if a.in != nil {
		a.mu.Unlock()
		return "", errors.New("this member already receives accounts from the other member")
	}
	a.in = in
	a.mu.Unlock()
	select {
	case err := <-in.done:
		if err != nil {
			return "", err
		}
		return "taken", nil
	case <-time.After(accountsWait):
		a.mu.Lock()
		if a.in == in {
			a.in = nil
		}
		a.mu.Unlock()
		return "", errors.New("the web service on this member did not accept them in time")
	}
}

// loginsOf are the superusers with their SSH keys, as the API server
// reports them: those whose names a Linux account can have; admins none
// (D322). ok is false for a report that cannot be read: nothing is changed
// then.
func loginsOf(accounts, keys []byte) ([]platform.Login, bool) {
	var recs []struct{ Name, Role string }
	var ks []struct {
		Name, Key, Comment string
		Added, Removed     int64
	}
	if json.Unmarshal(accounts, &recs) != nil || json.Unmarshal(keys, &ks) != nil {
		return nil, false
	}
	of := map[string][]sshkey.Key{}
	for _, k := range ks {
		if k.Removed > 0 && k.Added <= k.Removed {
			continue // what is left of a key that was removed (D364)
		}
		// Checked when it was stored, and here again: it is written to a
		// file sshd trusts.
		key, err := sshkey.Parse(k.Key)
		if err != nil {
			return nil, false
		}
		key.Comment = k.Comment
		of[k.Name] = append(of[k.Name], key)
	}
	var out []platform.Login
	for _, r := range recs {
		// The roles of package accounts, which vgwd does not import: it
		// would bring SQLite, and cgo, into vgwd.
		if r.Role == "superuser" && platform.LinuxName(r.Name) {
			out = append(out, platform.Login{Name: r.Name, Keys: of[r.Name]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, true
}

// hasSuperuser: a superuser of the gateway's own is among the accounts. The
// last one can be neither deleted nor demoted, and none comes from the other
// member without one: accounts that have none are of a store that was lost,
// or moved, and made anew (D364).
func hasSuperuser(accounts []byte) bool {
	var recs []struct{ Role, Source string }
	_ = json.Unmarshal(accounts, &recs)
	return slices.ContainsFunc(recs, func(r struct{ Role, Source string }) bool { return r.Role == "superuser" && r.Source == "" })
}

// linuxLogins is the platform's part: the Linux accounts and their keys.
type linuxLogins interface {
	HomeKeysOf(names []string) map[string]platform.HomeKeys
	RulesBegan() bool
	SyncLogins(ctx context.Context, wanted []platform.Login) ([]string, error)
	KeysUnread() error
}

// loginsSync does the work away from the API server's report, which waits
// for nothing.
type loginsSync struct {
	mu   sync.Mutex
	busy bool
	// last is what is in force; "" nothing yet.
	last string
	// home are keys of Linux accounts about to come under the gateway's
	// rules (D362), offered to the API server until it has stored them;
	// asked are the accounts whose home directories were looked at.
	home  map[string][]string
	asked map[string]bool
	// lost: the accounts have no superuser, which was said.
	lost bool
	// unread: why sshd takes none of the keys, as it was said last.
	unread string
	wg     sync.WaitGroup
}

// report takes what the API server says, has it put in force, and returns
// the keys it is to store, and whether all it said is in force.
func (s *loginsSync) report(lx linuxLogins, ctx context.Context, r control.AccountsReport) (home map[string][]string, ready bool) {
	want, ok := loginsOf(r.Data, r.Keys)
	if !ok {
		return nil, false
	}
	key := string(r.Data) + "\x00" + string(r.Keys)
	s.mu.Lock()
	defer s.mu.Unlock()
	if lost := !hasSuperuser(r.Data); lost || s.lost {
		if lost != s.lost && lost {
			log.Print("the Linux accounts for SSH: the gateway's accounts have no superuser of its own, as if their store was lost: " +
				"nobody's SSH keys, Linux account or sessions are touched until they have one (restore the accounts, or \"vgw admin create\")")
		}
		if s.lost = lost; lost {
			return nil, false
		}
	}
	for _, n := range r.Adopted {
		delete(s.home, n)
	}
	if len(s.home) > 0 {
		return s.home, false
	}
	if s.busy {
		return nil, false
	}
	if lx.RulesBegan() {
		s.last, s.asked = "", nil
	}
	if key == s.last {
		return nil, true
	}
	s.busy = true
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		last := ""
		if s.ask(lx, want) {
			notes, err := lx.SyncLogins(ctx, want)
			for _, n := range notes {
				log.Print(n)
			}
			if err != nil {
				log.Printf("the Linux accounts for SSH: %v", err)
			} else {
				last = key
				log.Printf("the Linux accounts for SSH are those of %d superuser(s)", len(want))
			}
		}
		s.mu.Lock()
		s.busy = false
		if last != "" {
			s.last = last
		}
		s.mu.Unlock()
	}()
	return nil, false
}

// keysUnread is why sshd takes none of the gateway's keys, or "". Somebody,
// or a package, may change a directory on the way to them at any time, and
// sshd says so in its own log alone (D366); so it is looked at with every
// report, and the log has it once, and once when it is over.
func (s *loginsSync) keysUnread(lx linuxLogins) string {
	now := ""
	if err := lx.KeysUnread(); err != nil {
		now = err.Error()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if now != s.unread {
		if now != "" {
			log.Printf("WARNING: nobody logs in over SSH with a key of the gateway's accounts: %s", now)
		} else {
			log.Print("sshd takes the keys of the gateway's accounts again")
		}
		s.unread = now
	}
	return now
}

// ask looks for keys in the home directories of accounts that come under
// the gateway's rules now. It reports whether there was none to hand over:
// only then may the rules apply, or somebody who logged in with such a key
// until now would be shut out.
func (s *loginsSync) ask(lx linuxLogins, want []platform.Login) bool {
	s.mu.Lock()
	var names []string
	has := map[string]bool{}
	for _, w := range want {
		if !s.asked[w.Name] {
			names = append(names, w.Name)
		}
		for _, k := range w.Keys {
			has[w.Name+" "+k.Text()] = true
		}
	}
	s.mu.Unlock()
	found := lx.HomeKeysOf(names)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.asked == nil {
		s.asked, s.home = map[string]bool{}, map[string][]string{}
	}
	for n, h := range found {
		s.asked[n] = true
		for _, why := range h.Skipped {
			log.Printf("SSH keys of %s: not taken over: %s", n, why)
		}
		for _, k := range h.Keys {
			if !has[n+" "+k.Text()] {
				s.home[n] = append(s.home[n], strings.TrimSpace(k.Text()+" "+k.Comment))
			}
		}
		if len(h.Keys) == 0 {
			log.Printf("SSH keys of %s: none in the home directory of the Linux account to take over", n)
		}
	}
	return len(s.home) == 0
}
