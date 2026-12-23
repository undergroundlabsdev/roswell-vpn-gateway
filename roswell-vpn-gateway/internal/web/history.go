// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// revRow is a configuration in the history, as the API gives it (D318).
type revRow struct {
	ID     string    `json:"id"`
	Number int       `json:"number"`
	Since  time.Time `json:"since"`
	Until  time.Time `json:"until"`
	By     string    `json:"by"`
}

// historyData is the History page: the running configuration and the kept
// ones, or, with Shown set, one of them compared with the running one.
type historyData struct {
	Running *revRow  `json:"running"`
	Rows    []revRow `json:"history"`
	Shown   *revRow
}

func (s *Server) loadHistory(tok string) *historyData {
	h := &historyData{}
	_, _ = s.API.Do("GET", "/api/v1/config/revisions", tok, nil, h)
	return h
}

// find is the kept revision with that ID; nil when there is none.
func (h *historyData) find(id string) *revRow {
	for i := range h.Rows {
		if h.Rows[i].ID == id {
			return &h.Rows[i]
		}
	}
	return nil
}

// history lists the configurations that ran, newest first.
func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "History", "history")
	if !ok {
		return
	}
	p.Over = s.loadOverview(tok)
	p.Pending = p.Over.Pending
	p.History = s.loadHistory(tok)
	s.render(w, http.StatusOK, "history.html", p)
}

// historyCompare shows what loading a kept revision would change: the
// running configuration against it, as the Changes page would show it.
func (s *Server) historyCompare(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "History", "history")
	if !ok {
		return
	}
	p.Over = s.loadOverview(tok)
	p.Pending = p.Over.Pending
	h := s.loadHistory(tok)
	id := r.PathValue("id")
	if h.Shown = h.find(id); h.Shown == nil {
		http.NotFound(w, r)
		return
	}
	p.History = h
	var ans struct {
		Text    string
		Message string
	}
	status, err := s.API.Do("GET", "/api/v1/config/revision?id="+url.QueryEscape(id), tok, nil, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	default:
		p.Diff = diff(s.configText(tok, "running"), ans.Text)
	}
	s.render(w, http.StatusOK, "history.html", p)
}

// historyLoad makes a kept revision the candidate; it is then reviewed
// and committed on the Changes page like any change.
func (s *Server) historyLoad(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Changes", "changes")
	if !ok {
		return
	}
	id := r.PathValue("id")
	name := "That revision"
	if row := s.loadHistory(tok).find(id); row != nil && row.Number > 0 {
		name = fmt.Sprintf("Revision %d", row.Number)
	}
	var ans configResult
	status, err := s.API.Do("POST", "/api/v1/config/load-revision", tok, map[string]string{"id": id, "password": r.PostFormValue("password")}, &ans)
	if ans.Error == "password" {
		p.AskPassword = r.URL.Path
	}
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK || !ans.OK:
		p.Error = ans.Message
	default:
		p.Notice = name + " is now the candidate configuration. It takes effect when you commit. To keep the running configuration, discard the candidate configuration."
	}
	s.showChanges(w, tok, p)
}
