// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"encoding/json"
	"errors"
	"log"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/platform"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/syncmeta"
)

// accountsSync carries the admin accounts between the API server, which
// holds them, and the cluster channel (SPEC §8.2). vgwd does not read
// them: it keeps what the API server last said they are, offers that to
// the other member, and hands the other member's to the API server, which
// checks and stores them.
type accountsSync struct {
	d  *daemon
	tr *syncmeta.Tracker

	mu    sync.Mutex
	at    time.Time // when the API server last reported
	data  []byte
	hash  string
	empty bool
	// in is the other member's accounts on their way to the API server.
	in *accountsIn
}

type accountsIn struct {
	revision int
	data     []byte
	handed   bool
	done     chan error
}

const (
	// The API server reports every few seconds; older than this, what it
	// said is not offered any more.
	accountsFresh = 20 * time.Second
	// How long the other member is kept waiting for the API server here.
	accountsWait = 8 * time.Second
)

func newAccountsSync(d *daemon) *accountsSync {
	return &accountsSync{d: d, tr: &syncmeta.Tracker{Path: filepath.Join(d.lx.StateDir, "accounts-sync.json")}}
}

// fromAPI takes the API server's report and answers it.
func (a *accountsSync) fromAPI(req control.Request) control.Response {
	var r control.AccountsReport
	if err := json.Unmarshal([]byte(req.Text), &r); err != nil {
		return fail("accounts report not understood: %v", err)
	}
	clustered := a.d.cluster.clustered()
	hash := cluster.HashOf(r.Data)
	a.mu.Lock()
	changed := !a.at.IsZero() && hash != a.hash
	a.at, a.data, a.hash, a.empty = time.Now(), r.Data, hash, r.Count == 0
	var reply control.AccountsReply
	reply.Clustered = clustered
	if in := a.in; in != nil {
		switch {
		case r.Took == in.revision && in.handed:
			var err error
			if r.TookError != "" {
				err = errors.New(r.TookError)
			} else if hash != cluster.HashOf(in.data) {
				err = errors.New("the accounts stored are not the ones that were sent")
			} else {
				err = a.tr.Took(in.revision, hash)
			}
			in.done <- err
			a.in, changed = nil, false
		case !in.handed:
			in.handed = true
			reply.Take, reply.Revision = in.data, in.revision
		}
	}
	a.mu.Unlock()
	// A change of the accounts goes to the other member now.
	if changed && clustered {
		a.d.cluster.nudge()
	}
	a.syncLogins(r.Data)
	b, _ := json.Marshal(reply)
	return control.Response{OK: true, Text: string(b)}
}

// state is what this member tells the other about its accounts; nil while
// the API server has not said, or has stopped saying, what they are.
func (a *accountsSync) state() *cluster.ConfigState {
	a.mu.Lock()
	fresh, hash, empty := time.Since(a.at) < accountsFresh, a.hash, a.empty
	a.mu.Unlock()
	if !fresh {
		return nil
	}
	m, err := a.tr.State(hash, empty)
	if err != nil {
		log.Printf("cluster: the record of the accounts cannot be kept: %v", err)
		return nil
	}
	return &cluster.ConfigState{Revision: m.Revision, Hash: m.Hash, Synced: m.Synced, Adopt: m.Adopt, Force: m.Force}
}

// out returns the accounts to send.
func (a *accountsSync) out(atLeast int) (cluster.AccountsBundle, error) {
	a.mu.Lock()
	fresh, data, hash, empty := time.Since(a.at) < accountsFresh, a.data, a.hash, a.empty
	a.mu.Unlock()
	if !fresh {
		return cluster.AccountsBundle{}, errors.New("the web service on this member has not said what its accounts are")
	}
	m, err := a.tr.Out(hash, empty, atLeast)
	if err != nil {
		return cluster.AccountsBundle{}, err
	}
	return cluster.AccountsBundle{Revision: m.Revision, Force: m.Force, Data: data}, nil
}

// take hands the other member's accounts to the API server and waits for
// its answer. They are not taken when this member's accounts have changed
// since the two held the same, unless an admin chose.
func (a *accountsSync) take(b cluster.AccountsBundle) (string, error) {
	st := a.state()
	if st == nil {
		return "", errors.New("the web service on this member does not answer")
	}
	if !(st.Adopt || b.Force || st.Hash == st.Synced) {
		return "", errors.New("this member's accounts have changed since the two held the same; choose on the Cluster page which stay")
	}
	in := &accountsIn{revision: b.Revision, data: b.Data, done: make(chan error, 1)}
	a.mu.Lock()
	if a.in != nil {
		a.mu.Unlock()
		return "", errors.New("accounts from the other member are being taken already")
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
		return "", errors.New("the web service on this member did not take them in time")
	}
}

// loginNames are the accounts that get a Linux account for SSH (D321):
// superusers whose names a Linux account can have; admins none (D322).
// ok is false for a report that cannot be read: nothing is changed then.
func loginNames(data []byte) ([]string, bool) {
	var recs []struct{ Name, Role string }
	if json.Unmarshal(data, &recs) != nil {
		return nil, false
	}
	var out []string
	for _, r := range recs {
		// The roles of package accounts, which vgwd does not import: it
		// would bring SQLite, and cgo, into vgwd.
		if r.Role == "superuser" && platform.LinuxName(r.Name) {
			out = append(out, r.Name)
		}
	}
	sort.Strings(out)
	return out, true
}

// logins remembers the names last synced, so that the Linux accounts are
// changed only when the set does.
var logins struct {
	sync.Mutex
	last string
}

// syncLogins keeps the Linux accounts in step with the gateway's accounts,
// away from the API server's report.
func (a *accountsSync) syncLogins(data []byte) {
	names, ok := loginNames(data)
	if !ok {
		return
	}
	key := strings.Join(names, ",")
	go func() {
		logins.Lock()
		defer logins.Unlock()
		if key == logins.last {
			return
		}
		if err := a.d.lx.SyncLogins(a.d.ctx, names); err != nil {
			log.Printf("the Linux accounts for SSH: %v", err)
			return
		}
		logins.last = key
		log.Printf("the Linux accounts for SSH are those of %d superuser(s)", len(names))
	}()
}
