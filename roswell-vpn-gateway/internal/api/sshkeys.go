// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"errors"
	"log"
	"net/http"
	"slices"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/sshkey"
)

// The SSH keys of the accounts (D362): a superuser manages everybody's.

// keyRow is a key as the API shows it.
type keyRow struct {
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Fingerprint string    `json:"fingerprint"`
	Added       time.Time `json:"added"`
}

// keyRows are an account's keys, and whether it can log in over SSH at all:
// a superuser whose name a Linux account can have.
func (s *Server) keyRows(a accounts.Account) (rows []keyRow, ssh bool) {
	rows = []keyRow{}
	if !sshAllowed(a.Role) {
		return rows, false
	}
	keys, _ := s.Accounts.Keys(a.Name)
	for _, k := range keys {
		rows = append(rows, keyRow{Name: k.Comment, Kind: k.What, Fingerprint: k.Fingerprint(), Added: k.Added})
	}
	return rows, platform.LinuxName(a.Name)
}

// addKey reads a key as it was pasted and gives it to an account. A name
// given with it takes the place of the key's own comment.
func (s *Server) addKey(account, text, name string) (sshkey.Key, error) {
	k, err := sshkey.Parse(text)
	if err != nil {
		return k, err
	}
	if n := sshkey.Comment(name); n != "" {
		k.Comment = n
	}
	return k, s.Accounts.AddKey(account, k)
}

// changeKeys carries out one change, for the web interface and for root's
// command line, and writes the audit line.
func (s *Server) changeKeys(who, from, action, account, text, name, fingerprint string) error {
	switch action {
	case "add":
		k, err := s.addKey(account, text, name)
		if err != nil {
			return err
		}
		audit(who, from, "account %s: SSH key %s added", account, keyName(k))
	default:
		k, err := s.Accounts.DeleteKey(account, fingerprint)
		if err != nil {
			return err
		}
		audit(who, from, "account %s: SSH key %s removed", account, keyName(k.Key))
	}
	s.accountsChanged()
	return nil
}

// keysPost adds or removes a key. Adding one opens a way in that outlives
// the session, so the password of who asks is taken again (D361, F28): a
// session alone, stolen or left open, must not be able to.
func (s *Server) keysPost(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	var req struct {
		Action      string `json:"action"` // add or delete
		Name        string `json:"name"`   // the account
		Key         string `json:"key"`
		KeyName     string `json:"key_name"`
		Fingerprint string `json:"fingerprint"`
		Password    string `json:"password"`
	}
	if !read(w, r, &req) {
		return
	}
	switch req.Action {
	case "add":
		// What is wrong with the key is said before the password is asked.
		if _, err := sshkey.Parse(req.Key); err != nil {
			accountError(w, err)
			return
		}
		if !s.proven(w, sess, req.Password, "an SSH key is added") {
			return
		}
	case "delete":
	default:
		fail(w, http.StatusBadRequest, "bad_request", "unknown action")
		return
	}
	if err := s.changeKeys(sess.name, sess.from, req.Action, req.Name, req.Key, req.KeyName, req.Fingerprint); err != nil {
		accountError(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// adoptKeys stores keys that logged a Linux account in until now as keys of
// the gateway's account of that name (D362), and says which accounts are
// done: what can never be taken is logged and not asked for again. A store
// that cannot be written now is no such reason (D364): the account is not
// done, and keeps the SSH it has until it is.
func (s *Server) adoptKeys(home map[string][]string) (done []string) {
	for name, lines := range home {
		later := ""
		for _, l := range lines {
			k, err := sshkey.Parse(l)
			if err == nil {
				err = s.Accounts.AddKey(name, k)
				if err != nil && !slices.ContainsFunc([]error{accounts.ErrNotFound, accounts.ErrKeyRole, accounts.ErrKeyHad, accounts.ErrKeysMax}, func(e error) bool { return errors.Is(err, e) }) {
					later = err.Error()
					continue
				}
			}
			switch {
			case errors.Is(err, accounts.ErrKeyHad): // at an earlier try
			case err != nil:
				audit(name, "the gateway", "account %s: the SSH key %s of the Linux account was not taken over: %v", name, keyName(k), err)
			default:
				audit(name, "the gateway", "account %s: the SSH key %s of the Linux account is the gateway's account's now", name, keyName(k))
			}
		}
		s.mu.Lock()
		said := s.adoptLater[name]
		if s.adoptLater == nil {
			s.adoptLater = map[string]string{}
		}
		s.adoptLater[name] = later
		s.mu.Unlock()
		if later == "" {
			done = append(done, name)
		} else if later != said {
			log.Printf("account %s: the SSH keys of the Linux account cannot be stored now and are tried again; until then it keeps the SSH it has: %s", name, oneLine(later))
		}
	}
	return done
}
