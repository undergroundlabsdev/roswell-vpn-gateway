// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/localzone"
)

// System › Maintenance (D374): the Updates tab (the waiting updates, Check
// Now, Install Updates, the last update and the schedule) and the Restart
// and Shut Down tab.

type updSchedule struct {
	Enabled  bool   `json:"enabled"`
	Schedule string `json:"schedule"`
	Weekday  string `json:"weekday,omitempty"`
	Time     string `json:"time"`
	Install  string `json:"install,omitempty"`
	Restart  string `json:"restart,omitempty"`
}

// InstallAll and RestartWhenNecessary are the choices that are not the
// default.
func (s updSchedule) InstallAll() bool           { return s.Install == "all" }
func (s updSchedule) RestartWhenNecessary() bool { return s.Restart == "when-necessary" }

type updRun struct {
	Trigger          string   `json:"trigger"`
	Kind             string   `json:"kind"`
	By               string   `json:"by"`
	After            string   `json:"after"`
	Follow           bool     `json:"follow"`
	Asked            int64    `json:"asked"`
	Start            int64    `json:"start"`
	End              int64    `json:"end"`
	Phase            string   `json:"phase"`
	Error            string   `json:"error"`
	Note             string   `json:"note"`
	Installed        []string `json:"installed"`
	Removed          []string `json:"removed"`
	Output           []string `json:"output"`
	RestartNecessary bool     `json:"restart_necessary"`
	Restarted        int64    `json:"restarted"`
	Before           []string `json:"before"`
	TunnelsUp        int64    `json:"tunnels_up"`
	Down             []string `json:"down"`
	GaveUp           bool     `json:"gave_up"`
}

// Active: the run is not over.
func (r *updRun) Active() bool {
	return r != nil && (r.Phase == "started" || r.Phase == "running" || r.Phase == "restarting")
}

// State says where the run is, in words.
func (r *updRun) State() string {
	switch r.Phase {
	case "started":
		return "starts"
	case "running":
		return "installs now"
	case "restarting":
		return "restarts the gateway"
	case "failed":
		return "failed"
	}
	if r.TunnelsUp == 0 && len(r.Before) > 0 && !r.GaveUp {
		return "done, waits for its tunnels"
	}
	return "done"
}

// What says what the run installs; Who who started it.
func (r *updRun) What() string {
	if r.Kind == "security" {
		return "Security updates"
	}
	return "All waiting updates"
}

func (r *updRun) Who() string {
	switch r.Trigger {
	case "schedule":
		return "the schedule"
	case "follow":
		return "after the update of " + r.After
	}
	return r.By
}

// When writes a time of the run in the gateway's time.
func (r *updRun) When(unix int64) string { return unixTime(unix) }

func unixTime(unix int64) string {
	if unix == 0 {
		return ""
	}
	return localzone.In(time.Unix(unix, 0)).Format("2006-01-02 15:04")
}

type updPeer struct {
	Name   string `json:"name"`
	Seen   int64  `json:"seen"`
	Member *struct {
		Waiting  int     `json:"waiting"`
		Security int     `json:"security"`
		Restart  bool    `json:"restart"`
		Checked  int64   `json:"checked"`
		Run      *updRun `json:"run"`
		Note     string  `json:"note"`
	} `json:"member"`
}

type updState struct {
	Checked  int64    `json:"checked"`
	Total    int      `json:"total"`
	Security int      `json:"security"`
	Packages []string `json:"packages"`
	Reboot   bool     `json:"reboot"`
	Problem  string   `json:"problem"`
	Run      *updRun  `json:"run"`
	Note     string   `json:"note"`
	Checking bool     `json:"checking"`
	Next     int64    `json:"next"`
	Order    string   `json:"order"`
	Peer     *updPeer `json:"peer"`
}

func (u *updState) CheckedAt() string { return unixTime(u.Checked) }
func (u *updState) NextAt() string    { return unixTime(u.Next) }

type maintData struct {
	Schedule updSchedule `json:"schedule"`
	Pending  bool        `json:"pending"`
	Running  bool        `json:"running"`
	Weekdays []string    `json:"weekdays"`
	State    *updState   `json:"state"`
}

// Refresh: the page shows a refresh of the lists or an update in progress,
// and loads itself again.
func (d *maintData) Refresh() bool {
	return d.State != nil && (d.State.Checking || d.State.Run.Active())
}

func (s *Server) maintLoad(tok string, p *page) *maintData {
	d := &maintData{State: &updState{}}
	if status, err := s.API.Do("GET", "/api/v1/updates", tok, nil, d); err != nil || status != http.StatusOK {
		p.Error = "The state of the updates could not be read."
	}
	if d.State == nil {
		d.State = &updState{}
	}
	return d
}

func (s *Server) maintUpdatesPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Maintenance", "maintenance")
	if !ok {
		return
	}
	// The part of the page that is open (D381); the template checks it.
	p.Tab, p.Sub = "updates", r.URL.Query().Get("sub")
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration. It takes effect when you commit."
	}
	p.Maint = s.maintLoad(tok, &p)
	s.render(w, http.StatusOK, "maintupdates.html", p)
}

// maintAct sends an action and shows its answer or its refusal.
func (s *Server) maintAct(tok string, p *page, path string, body any) bool {
	var ans struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}
	status, err := s.API.Do("POST", path, tok, body, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK || !ans.OK:
		p.Error = ans.Message
		if p.Error == "" {
			p.Error = "The gateway refused it."
		}
	default:
		p.Notice = ans.Message
		return true
	}
	return false
}

func (s *Server) maintUpdatesPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Maintenance", "maintenance")
	if !ok {
		return
	}
	p.Tab, p.Sub = "updates", r.URL.Query().Get("sub")
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	switch f("do") {
	case "save":
		in := updSchedule{Enabled: f("enabled") != "", Schedule: f("schedule"), Weekday: f("weekday"), Time: f("time")}
		if in.Schedule != "weekly" {
			in.Weekday = ""
		}
		if f("install") == "all" {
			in.Install = "all"
		}
		if f("restart") == "when-necessary" {
			in.Restart = "when-necessary"
		}
		var ans configResult
		status, err := s.API.Do("PUT", "/api/v1/updates", tok, in, &ans)
		if p.result(status, err, ans) {
			http.Redirect(w, r, withSub("/maintenance/updates?done=saved", r), http.StatusSeeOther)
			return
		}
	case "check":
		s.maintAct(tok, &p, "/api/v1/updates/check", map[string]any{})
	case "install":
		if f("confirm") == "" {
			p.Error = "Select Yes to confirm that the gateway installs the updates now."
			break
		}
		if s.maintAct(tok, &p, "/api/v1/updates/install", map[string]any{"password": r.PostFormValue("password")}) {
			p.Notice = "The update started. This page shows its progress."
		}
	}
	p.Maint = s.maintLoad(tok, &p)
	s.render(w, http.StatusOK, "maintupdates.html", p)
}

func (s *Server) maintPowerPage(w http.ResponseWriter, r *http.Request) {
	_, p, ok := s.authed(w, r, "Maintenance", "maintenance")
	if !ok {
		return
	}
	p.Tab = "power"
	s.render(w, http.StatusOK, "maintpower.html", p)
}

func (s *Server) maintPowerPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Maintenance", "maintenance")
	if !ok {
		return
	}
	p.Tab = "power"
	action := r.PostFormValue("do")
	switch {
	case p.Over.Other() != nil:
		// The buttons act on the gateway the admin is logged in to.
		p.Error = "The other member is selected in the Gateway bar. To restart or shut down " + p.Over.Other().Name + ", log in to its web interface."
	case action != "restart" && action != "shutdown":
		p.Error = "Select Restart or Shut Down."
	case r.PostFormValue("confirm") == "":
		p.Error = "Select Yes to confirm."
	default:
		s.maintAct(tok, &p, "/api/v1/system/power", map[string]any{"action": action, "password": r.PostFormValue("password")})
	}
	s.render(w, http.StatusOK, "maintpower.html", p)
}

// CanOperate: the role acts on what runs (Check Now): operator and above.
func (p page) CanOperate() bool { return canOperate(p.Role) }
