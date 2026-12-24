// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/json"
	"net/http"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// Alerts through the API (D375): the candidate's settings, read by every
// role that reads the configuration with the two secrets as the
// placeholder, changed by an admin; the alerts this gateway sent; a test
// alert with the candidate's settings, by an admin.

func (s *Server) alertsGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, pending, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	a := config.Alerts{}
	if red := c.Redact(); red.Alerts != nil {
		a = *red.Alerts
	}
	run, _, ok := s.load(w, sess, "running")
	if !ok {
		return
	}
	monitored := []string{}
	for _, v := range c.VPNConnections {
		if v.Monitored {
			monitored = append(monitored, v.Name)
		}
	}
	cas := []string{}
	if resp, err := s.Backend(control.Request{Op: control.OpPKI, Sub: control.PKIList}); err == nil && resp != nil {
		for _, it := range resp.PKI {
			if it.Kind == control.PKIKindTrusted {
				cas = append(cas, it.Name)
			}
		}
	}
	var sent json.RawMessage = []byte("[]")
	if resp, err := s.Backend(control.Request{Op: control.OpAlerts, Sub: "status"}); err == nil && resp != nil && resp.OK && json.Valid([]byte(resp.Text)) && resp.Text != "null" {
		sent = []byte(resp.Text)
	}
	reply(w, http.StatusOK, map[string]any{"alerts": a, "pending": pending, "running": run.Alerts.On(), "events": config.AlertEvents,
		"monitored": monitored, "trusted_cas": cas, "sent": sent})
}

func (s *Server) alertsPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in config.Alerts
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	run, _, ok := s.load(w, sess, "running")
	if !ok {
		return
	}
	var typedNow bool
	if in.Email != nil {
		typedNow = typedNow || typed(in.Email.Password)
	}
	if in.Webhook != nil {
		typedNow = typedNow || typed(in.Webhook.Secret)
	}
	// A secret left as the placeholder keeps its value, for the place it
	// was typed for only.
	one := &config.Config{Alerts: &in}
	if missing := one.RestoreSecrets(c, run); len(missing) > 0 {
		reply(w, http.StatusOK, map[string]any{"saved": false, "problems": missing})
		return
	}
	c.Alerts, c.Typed = one.Alerts, typedNow
	if !in.Enabled && in.Email == nil && in.Webhook == nil && len(in.Off) == 0 && !in.AllUpdates {
		c.Alerts = nil
	}
	s.store(w, r, sess, c)
}

// alertsTest sends a test alert with the candidate's settings.
func (s *Server) alertsTest(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	resp, err := s.Backend(control.Request{Op: control.OpAlerts, Sub: "test", By: sess.name, Role: sess.role})
	if err != nil || resp == nil {
		fail(w, http.StatusServiceUnavailable, "unavailable", "the gateway does not answer")
		return
	}
	var results json.RawMessage = []byte("[]")
	if json.Valid([]byte(resp.Text)) && resp.Text != "" && resp.Text != "null" {
		results = []byte(resp.Text)
	}
	reply(w, http.StatusOK, map[string]any{"ok": resp.OK, "message": resp.Error, "results": results})
}
