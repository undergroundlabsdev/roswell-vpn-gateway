// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/json"
	"errors"
	"log"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/totp"
)

// The admin accounts in a cluster (SPEC §8.2). This process holds them;
// vgwd carries them to and from the other member. Every few seconds it is
// told what the accounts are now, and its answer may hold the other
// member's, which then replace these: they are checked here, stored, and
// the sessions of every account that is gone or changed are ended.

// AccountsSync is one such exchange. It reports whether this gateway is in
// a cluster.
func (s *Server) AccountsSync() (bool, error) {
	var rep control.AccountsReport
	var err error
	export := func() error {
		if rep.Data, rep.Count, err = s.Accounts.Export(); err == nil {
			rep.Keys, err = s.Accounts.ExportKeys()
		}
		rep.UsedCodes = s.usedCodes()
		return err
	}
	if err := export(); err != nil {
		return false, err
	}
	// At most one set is taken per exchange; the second round tells vgwd
	// what became of it.
	for round := 0; ; round++ {
		text, _ := json.Marshal(rep)
		resp, err := s.Backend(control.Request{Op: control.OpAccounts, Text: string(text)})
		if err != nil {
			return false, err
		}
		if !resp.OK {
			return false, errors.New(resp.Error)
		}
		var reply control.AccountsReply
		if err := json.Unmarshal([]byte(resp.Text), &reply); err != nil {
			return false, err
		}
		s.mu.Lock()
		s.loginsReady, s.keysUnread, s.clustered = reply.LoginsReady, reply.KeysUnread, reply.Clustered
		s.mu.Unlock()
		if reply.Take == nil && len(reply.HomeKeys) > 0 && round == 0 {
			rep = control.AccountsReport{Adopted: s.adoptKeys(reply.HomeKeys)}
			if err := export(); err != nil {
				return false, err
			}
			continue
		}
		if reply.Take == nil || round > 0 {
			return reply.Clustered, nil
		}
		in := accounts.Incoming{Data: reply.Take, OverData: rep.Data, OverKeys: rep.Keys}
		if reply.WithKeys {
			in.Keys, in.Merge = reply.TakeKeys, reply.Merge
			if in.Keys == nil {
				in.Keys = []byte("[]")
			}
		}
		changed, ierr := s.Accounts.Take(in)
		rep = control.AccountsReport{Took: reply.Revision}
		if ierr != nil {
			rep.TookError = ierr.Error()
			log.Printf("accounts from the other member (revision %d) were not taken: %v", reply.Revision, ierr)
		} else {
			for _, name := range changed {
				s.endSessions(name)
			}
			log.Printf("accounts revision %d taken from the other member; %d account(s) changed or removed", reply.Revision, len(changed))
		}
		if err := export(); err != nil {
			return false, err
		}
	}
}

// usedCodes are the codes of second factors used here lately, for the other
// member of the cluster (D363), and the names the admins of a directory
// logged in with (D364).
func (s *Server) usedCodes() []control.UsedCode {
	used, err := s.Accounts.UsedSince(totp.Step(s.now().Add(-10 * time.Minute)))
	if err != nil {
		log.Printf("the codes used lately could not be read: %v", err)
		return nil
	}
	var out []control.UsedCode
	for name, step := range used {
		out = append(out, control.UsedCode{Name: name, Step: step})
	}
	names, err := s.Accounts.LoginNamesSince(s.now().Add(-10 * time.Minute))
	if err != nil {
		log.Printf("the names of the last logins could not be read: %v", err)
	}
	for name, n := range names {
		out = append(out, control.UsedCode{Name: name, As: n.Asked, Step: totp.Step(n.At)})
	}
	return out
}

// usedWait is how long a login waits to hear which codes were used on the
// other member; tests shorten it.
var usedWait = 2 * time.Second

// takeUsedCodes makes the codes used on the other member good for nothing
// here, before one is checked. vgwd has them already: nobody waits for the
// other member, and a login goes on without vgwd's answer.
func (s *Server) takeUsedCodes() {
	s.mu.Lock()
	clustered := s.clustered
	s.mu.Unlock()
	if !clustered {
		return
	}
	said := make(chan []control.UsedCode, 1)
	go func() {
		var used []control.UsedCode
		resp, err := s.Backend(control.Request{Op: control.OpAccounts, Sub: control.UsedCodes})
		if err == nil && resp != nil && resp.OK {
			err = json.Unmarshal([]byte(resp.Text), &used)
		}
		if err != nil {
			log.Printf("which codes were used on the other member is not known: %v", err)
		}
		said <- used
	}()
	select {
	case used := <-said:
		for _, u := range used {
			if u.As != "" {
				if err := s.Accounts.SetLoginName(u.Name, u.As, totp.Start(u.Step)); err != nil {
					log.Printf("the name of a login on the other member could not be recorded: %v", err)
				}
				continue
			}
			if err := s.Accounts.Used(u.Name, u.Step); err != nil {
				log.Printf("a code used on the other member could not be recorded: %v", err)
			}
		}
	case <-time.After(usedWait):
		log.Print("which codes were used on the other member is not known: no answer")
	}
}

// accountsChanged has vgwd told now, not at the next round: who lost an SSH
// key or the account is shut out at once.
func (s *Server) accountsChanged() {
	s.syncOnce.Do(func() { s.syncNow = make(chan struct{}, 1) })
	select {
	case s.syncNow <- struct{}{}:
	default:
	}
}

// AccountsLoop keeps the exchange going until the process ends.
func (s *Server) AccountsLoop() {
	failed := false
	for {
		if _, err := s.AccountsSync(); err != nil {
			if !failed {
				log.Printf("the accounts could not be reported to vgwd: %v", err)
			}
			failed = true
		} else {
			failed = false
		}
		s.syncOnce.Do(func() { s.syncNow = make(chan struct{}, 1) })
		select {
		case <-s.syncNow:
		case <-time.After(2 * time.Second):
		}
	}
}
