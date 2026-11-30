// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/json"
	"errors"
	"log"
	"time"

	"roswell-vpn-gateway/internal/control"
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
	if rep.Data, rep.Count, err = s.Accounts.Export(); err != nil {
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
		if reply.Take == nil || round > 0 {
			return reply.Clustered, nil
		}
		changed, ierr := s.Accounts.Import(reply.Take)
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
		if rep.Data, rep.Count, err = s.Accounts.Export(); err != nil {
			return false, err
		}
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
		time.Sleep(2 * time.Second)
	}
}
