// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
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
	var in config.Backups
	if !read(w, r, &in) {
		return
	}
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
			reply(w, http.StatusOK, map[string]any{"saved": false, "problems": []string{"Backups: enter the passphrase; none is known"}})
			return
		}
	}
	c.Backups = &in
	if !in.Enabled && in.Server == "" {
		c.Backups = nil
	}
	s.store(w, c)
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
	case "test", "run":
		req.Sub = action
	default:
		fail(w, http.StatusNotFound, "not_found", "unknown action")
		return
	}
	resp, err := s.Backend(req)
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the gateway's apply daemon does not answer")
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
