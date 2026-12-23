// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"errors"
	"net/http"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/ldapauth"
	"roswell-vpn-gateway/internal/radiusauth"
	"roswell-vpn-gateway/internal/tacacsauth"
)

// The scheduled backups through the API (D320). Reading them is for every
// role that reads the configuration, the passphrase left out; the rest is
// a superuser's: a backup is a gateway bundle, with the gateway's keys.

func (s *Server) backupsGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, pending, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	b := config.Backups{Schedule: config.BackupDaily, Time: "02:00"}
	if red := c.Redact(); red.Backups != nil {
		b = *red.Backups
	}
	run, _, ok := s.load(w, sess, "running")
	if !ok {
		return
	}
	out := map[string]any{"backups": b, "pending": pending, "running": run.Backups.On(), "weekdays": config.Weekdays}
	// This gateway's key and its last backups; a cluster's other member's
	// as its last status says.
	if resp, err := s.Backend(control.Request{Op: control.OpBackup, Sub: "status"}); err == nil && resp.Backup != nil {
		out["public_key"], out["last"] = resp.Backup.PublicKey, resp.Backup
	}
	if ov, err := s.Backend(control.Request{Op: control.OpOverview}); err == nil && ov.Overview != nil && len(ov.Overview.Members) > 1 {
		if resp, err := s.Backend(control.Request{Op: control.OpStatus, Which: control.WhichPeer}); err == nil && resp.Member != nil && resp.Member.Status.Backup != nil {
			out["other"], out["other_key"] = resp.Member.Name, resp.Member.Status.Backup.PublicKey
		}
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) backupsPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	var req struct {
		config.Backups
		// Password of the account, again, when where the backups go or
		// their passphrase changes (D361).
		Password string `json:"password"`
	}
	if !read(w, r, &req) {
		return
	}
	in := req.Backups
	// A passphrase that is typed is a change, also when it is the one that
	// is stored: the question for the password would tell (D363).
	entered := typed(in.Passphrase)
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	if in.Passphrase == config.Redacted {
		// Kept as it is; none kept, none there: the placeholder is never
		// the passphrase (the check of the configuration says so).
		in.Passphrase = ""
		if c.Backups != nil && c.Backups.Passphrase != config.Redacted {
			in.Passphrase = c.Backups.Passphrase
		}
		if in.Passphrase == "" {
			reply(w, http.StatusOK, map[string]any{"saved": false, "problems": []string{"Backups: type the passphrase. The gateway does not have it"}})
			return
		}
	}
	if (entered || !in.SameDestination(c.Backups)) && !s.proven(w, sess, req.Password, "the destination of the backups or their passphrase changes") {
		return
	}
	c.Backups, c.Typed = &in, entered
	if !in.Enabled && in.Server == "" {
		c.Backups = nil
	}
	s.store(w, r, sess, c)
}

// proven checks the password of the account again, for what a session alone
// is not enough for (D361): a stolen session, or a browser left open, must
// not be able to send the gateway's keys away. An admin of a directory, or
// of a RADIUS or TACACS+ server, proves it there. It answers the request
// itself when the password is missing or not right.
func (s *Server) proven(w http.ResponseWriter, sess *session, password, why string) bool {
	if password == "" {
		fail(w, http.StatusForbidden, "password", "type the password of your account again: "+why)
		return false
	}
	if sess.source == "" {
		if !s.ownProven(w, sess, password, why, http.StatusForbidden, "password", "the password of your account is not correct") {
			return false
		}
	} else if !s.provenOutside(sess, password) {
		s.sourceFailed(sess.limitKey)
		audit(sess.name, sess.from, "the password typed again was not right (%s)", why)
		fail(w, http.StatusForbidden, "password", "the password of your account is not correct")
		return false
	}
	return true
}

// ownProven checks the password of the account of the gateway's own that a
// session is of. It costs a turn at the password hash, as a login does, and
// nothing while the account's passwords are refused from there (D363): a
// session of any role could otherwise keep every processor busy. A wrong
// one counts as at the login. It answers the request itself when it is not
// right, with the status and the words given.
func (s *Server) ownProven(w http.ResponseWriter, sess *session, password, why string, status int, code, wrong string) bool {
	if err := s.Accounts.Refused(sess.name, sess.limitKey); err != nil {
		fail(w, http.StatusTooManyRequests, "locked", "the password was not checked: "+err.Error())
		return false
	}
	done, ok := s.hashTurn(w, sess.limitKey)
	if !ok {
		return false
	}
	_, err := s.Accounts.CheckPasswordOf(sess.name, password, sess.limitKey)
	done()
	if err != nil {
		s.sourceFailed(sess.limitKey)
		audit(sess.name, sess.from, "the password typed again was not right (%s)%s", why, s.closedNow(sess.name, sess.limitKey))
		fail(w, status, code, wrong)
	}
	return err == nil
}

// provenOutside asks the server that knows an admin for the password. The
// attempt is counted before it is asked (D363).
func (s *Server) provenOutside(sess *session, password string) bool {
	undo, err := s.Accounts.ExternalTry(sess.name, sess.limitKey)
	if err != nil {
		return false
	}
	wrong := false
	defer func() {
		if !wrong {
			undo()
		}
	}()
	a, err := s.adminAuth("running")
	if err != nil {
		return false
	}
	switch {
	case sess.source == accounts.SourceLDAP && a.LDAP != nil:
		var res ldapauth.Result
		res, _, err = s.askDirectory(a.LDAP, sess.asked, password, true)
		if err == nil && !s.Accounts.Is(sess.name, identityOf(res)) {
			return false
		}
		wrong = errors.Is(err, ldapauth.ErrCredentials)
	case sess.source == accounts.SourceRADIUS && a.RADIUS != nil:
		_, _, err = s.askRADIUS(a.RADIUS, sess.asked, password)
		wrong = errors.Is(err, radiusauth.ErrCredentials)
	case sess.source == accounts.SourceTACACS && a.TACACS != nil:
		_, _, err = s.askTACACS(a.TACACS, sess.asked, password, sess.from)
		wrong = errors.Is(err, tacacsauth.ErrCredentials)
	default:
		return false
	}
	return err == nil
}

// backupsAct: scan the server's keys, test the settings of the candidate,
// or make a backup now with those of the running configuration.
func (s *Server) backupsAct(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	req := control.Request{Op: control.OpBackup, By: sess.name}
	switch action := r.PathValue("action"); action {
	case "scan":
		var in struct {
			Server string `json:"server"`
			Port   int    `json:"port"`
		}
		if !read(w, r, &in) {
			return
		}
		if in.Port == 0 {
			in.Port = 22
		}
		req.Sub, req.Name, req.Port = "scan", in.Server, in.Port
	case "test":
		req.Sub = action
	case "run":
		// A backup is a gateway bundle: as its export, it takes the
		// password of the account, not a session alone (D361).
		var in struct {
			Password string `json:"password"`
		}
		if !read(w, r, &in) || !s.proven(w, sess, in.Password, "a backup is made now") {
			return
		}
		req.Sub = action
	default:
		fail(w, http.StatusNotFound, "not_found", "unknown action")
		return
	}
	resp, err := s.Backend(req)
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		reply(w, http.StatusOK, map[string]any{"ok": false, "message": resp.Error})
	default:
		out := map[string]any{"ok": true, "message": resp.Text}
		if resp.Backup != nil {
			out["host_keys"], out["last"] = resp.Backup.HostKeys, resp.Backup
		}
		reply(w, http.StatusOK, out)
	}
}
