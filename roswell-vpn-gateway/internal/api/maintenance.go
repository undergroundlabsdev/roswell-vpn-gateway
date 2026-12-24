// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// Maintenance through the API (D374). The schedule of the updates is a
// setting of the configuration, as the other System settings: read by the
// roles that read it, changed by an admin, in the candidate. Check Now
// changes nothing and is for the operator and above. Installing the
// updates, restarting and shutting down the gateway stop its tunnels:
// a superuser's, with the password of the account again (as since 1.12.0
// for the other actions that a stolen session must not do).

func (s *Server) updatesGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, pending, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	sched := config.UpdateSchedule{Schedule: config.BackupDaily, Time: "03:00"}
	if c.Updates != nil {
		sched = *c.Updates
	}
	run, _, ok := s.load(w, sess, "running")
	if !ok {
		return
	}
	out := map[string]any{"schedule": sched, "pending": pending, "running": run.Updates.On(), "weekdays": config.Weekdays}
	if resp, err := s.Backend(control.Request{Op: control.OpUpdates, Sub: "status"}); err == nil && resp.Updates != nil {
		out["state"] = resp.Updates
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) updatesPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in config.UpdateSchedule
	if !read(w, r, &in) {
		return
	}
	if in.Schedule != config.BackupWeekly {
		in.Weekday = ""
	}
	// One form for each state (D372): the defaults are no value.
	if in.Install == config.UpdateSecurity {
		in.Install = ""
	}
	if in.Restart == config.UpdateNoRestart {
		in.Restart = ""
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	c.Updates = &in
	s.store(w, r, sess, c)
}

// updatesAct: check (refresh the package lists now) or install.
func (s *Server) updatesAct(w http.ResponseWriter, r *http.Request, sess *session) {
	req := control.Request{Op: control.OpUpdates, By: sess.name, Role: sess.role}
	switch r.PathValue("action") {
	case "check":
		if !s.need(w, sess, canOperate) {
			return
		}
		req.Sub = "check"
	case "install":
		if !s.need(w, sess, isSuper) {
			return
		}
		var in struct {
			Password string `json:"password"`
		}
		if !read(w, r, &in) || !s.proven(w, sess, in.Password, "the updates are installed now") {
			return
		}
		req.Sub = "install"
	default:
		fail(w, http.StatusNotFound, "not_found", "unknown action")
		return
	}
	s.maintenanceAnswer(w, sess, req, "updates "+req.Sub)
}

// powerPost restarts or shuts down the gateway.
func (s *Server) powerPost(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	var in struct {
		Action   string `json:"action"`
		Password string `json:"password"`
	}
	if !read(w, r, &in) {
		return
	}
	if in.Action != "restart" && in.Action != "shutdown" {
		fail(w, http.StatusBadRequest, "invalid", "the action must be restart or shutdown")
		return
	}
	if !s.proven(w, sess, in.Password, "the gateway is to "+map[string]string{"restart": "restart", "shutdown": "shut down"}[in.Action]) {
		return
	}
	s.maintenanceAnswer(w, sess, control.Request{Op: control.OpPower, Sub: in.Action, By: sess.name, Role: sess.role}, in.Action)
}

func (s *Server) maintenanceAnswer(w http.ResponseWriter, sess *session, req control.Request, what string) {
	resp, err := s.Backend(req)
	switch {
	case err != nil:
		audit(sess.name, sess.from, "%s: failed: the apply daemon does not answer", what)
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		audit(sess.name, sess.from, "%s: refused: %s", what, resp.Error)
		reply(w, http.StatusOK, map[string]any{"ok": false, "message": resp.Error})
	default:
		if req.Sub != "check" {
			audit(sess.name, sess.from, "%s: asked", what)
		}
		reply(w, http.StatusOK, map[string]any{"ok": true, "message": resp.Text, "state": resp.Updates})
	}
}
