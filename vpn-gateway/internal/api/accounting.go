// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"strconv"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/tacacsauth"
)

// TACACS+ accounting (D299): when the running configuration asks for it,
// the TACACS+ servers are told of every admin's login (a START record),
// its end (STOP), and each commit, confirmation and discard (a STOP record
// with the command), whoever knows the admin: the gateway, a directory,
// RADIUS or TACACS+. Whether to is asked of vgwd when a login completes or
// a command is done; the end of a session is accounted for when its start
// was. Records go out one at a time, after the request that made them has
// been answered: a server that is slow or down never holds up a login or a
// commit. What cannot be sent is in the log instead.

// Accounting gives one record to the servers; tests replace it.
type Accounting func(s tacacsauth.Settings, r tacacsauth.Record) (string, error)

// acctQueue bounds the records that wait: past it, one is dropped and the
// log says so.
const acctQueue = 256

type acctEvent struct {
	start bool
	user  string
	from  string
	task  string
	// begun is when the session began; at is when this happened.
	begun, at time.Time
	cmd       string
	// set is the settings the record goes out with; nil: those in force
	// when it is sent (the end of a session).
	set *control.TACACSAuth
}

type accounting struct {
	once sync.Once
	ch   chan acctEvent
}

func newTaskID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// account queues a record. It never waits.
func (s *Server) account(e acctEvent) {
	s.acct.once.Do(func() {
		s.acct.ch = make(chan acctEvent, acctQueue)
		go s.acctLoop()
	})
	select {
	case s.acct.ch <- e:
	default:
		log.Printf("accounting: a record of %s was dropped, as %d wait to be sent", e.user, acctQueue)
	}
}

func (s *Server) acctLoop() {
	for e := range s.acct.ch {
		t := e.set
		if t == nil {
			t = s.accountingOn()
		}
		if t == nil {
			continue
		}
		args := []string{"task_id=" + e.task, "service=" + t.Service}
		switch {
		case e.start:
			args = append(args, "start_time="+unix(e.at))
		case e.cmd != "":
			args = append(args, "stop_time="+unix(e.at), "elapsed_time=0", "cmd="+e.cmd)
		default:
			args = append(args, "start_time="+unix(e.begun), "stop_time="+unix(e.at), "elapsed_time="+strconv.FormatInt(int64(e.at.Sub(e.begun)/time.Second), 10))
		}
		send := s.Accounting
		if send == nil {
			send = tacacsauth.Send
		}
		if _, err := send(tacacsSettings(t), tacacsauth.Record{Start: e.start, User: e.user, RemAddr: e.from, Args: args}); err != nil {
			log.Printf("accounting: a record of %s could not be sent: %s", e.user, oneLine(err.Error()))
		}
	}
}

func unix(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

// accountingOn returns the TACACS+ settings when accounting is on.
func (s *Server) accountingOn() *control.TACACSAuth {
	a, err := s.adminAuth("running")
	if err != nil {
		log.Printf("accounting: the settings could not be read: %v", err)
		return nil
	}
	if a.TACACS == nil || !a.TACACS.Accounting {
		return nil
	}
	return a.TACACS
}

// loggedIn accounts for a session whose login is complete, and marks it
// so that its end is accounted for too. Called with s.mu not held.
func (s *Server) loggedIn(sess *session) {
	t := s.accountingOn()
	if t == nil {
		return
	}
	s.mu.Lock()
	sess.task = newTaskID()
	task, name, from, created := sess.task, sess.name, sess.from, sess.created
	s.mu.Unlock()
	s.account(acctEvent{start: true, user: name, from: from, task: task, begun: created, at: s.now(), set: t})
}

// ended accounts for the end of a session that had logged in. Called with
// s.mu held, after the session is taken out.
func (s *Server) ended(sess *session) {
	if sess.task == "" {
		return
	}
	s.account(acctEvent{user: sess.name, from: sess.from, task: sess.task, begun: sess.created, at: s.now()})
}

// accountCommand accounts for a change of the configuration's state.
func (s *Server) accountCommand(sess *session, cmd string) {
	if t := s.accountingOn(); t != nil {
		s.account(acctEvent{user: sess.name, from: sess.from, task: newTaskID(), at: s.now(), cmd: cmd, set: t})
	}
}
