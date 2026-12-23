// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Loopbacks have a list and a page of their own under Interfaces (D209),
// like Tunnel Interfaces.

func loopTab(t string) string {
	if t == "tags" {
		return t
	}
	return "ip"
}

// loopbacksPage lists the loopbacks.
func (s *Server) loopbacksPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Loopback Interfaces", "loopbacks")
	if !ok {
		return
	}
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.Net = s.loadNet(tok, &p)
	if only := r.URL.Query().Get("tag"); only != "" {
		p.LoopOnly = only
		kept := p.Net.Loops[:0:0]
		for _, l := range p.Net.Loops {
			if has(l.Tags, only) {
				kept = append(kept, l)
			}
		}
		p.Net.Loops = kept
	}
	p.FilterPath = "/interfaces/loopback"
	if p.Query = strings.TrimSpace(r.URL.Query().Get("q")); p.Query != "" {
		p.Net.Loops = found(p.Net.Loops, p.Query)
	}
	s.render(w, http.StatusOK, "loopbacks.html", p)
}

// loopbackEditPage is the page of one loopback, or of a new one.
func (s *Server) loopbackEditPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Loopback Interface", "loopbacks")
	if !ok {
		return
	}
	p.Net = s.loadNet(tok, &p)
	q := r.URL.Query()
	if q.Get("new") == "1" {
		next := uint32(1)
		for _, l := range p.Net.Loops {
			if l.ID >= next {
				next = l.ID + 1
			}
		}
		p.Loop, p.LoopNew = &netLoop{ID: next, VirtualRouter: strings.ToUpper(strings.TrimSpace(q.Get("vr")))}, true
		if p.Loop.VirtualRouter == "" && len(p.Net.VRs) > 0 {
			p.Loop.VirtualRouter = p.Net.VRs[0].Name
		}
	} else {
		for i := range p.Net.Loops {
			if l := &p.Net.Loops[i]; strconv.FormatUint(uint64(l.ID), 10) == q.Get("id") {
				p.Loop = l
			}
		}
	}
	if p.Loop == nil {
		http.Redirect(w, r, "/interfaces/loopback", http.StatusSeeOther)
		return
	}
	p.Tab = loopTab(q.Get("tab"))
	s.render(w, http.StatusOK, "loopbackedit.html", p)
}

// loopbackPost adds, changes or deletes a loopback.
func (s *Server) loopbackPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Loopback Interface", "loopbacks")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	id := f("id")
	n, _ := strconv.ParseUint(id, 10, 32)
	path := "/api/v1/loopbacks/" + url.PathEscape(id)
	edit := netLoop{ID: uint32(n), Label: fmt.Sprintf("LO-%04d", n), VirtualRouter: f("virtual_router"), Addresses: listField(r, "addresses", true),
		Comment: f("comment"), Tags: tagsOf(r.PostForm)}
	isNew := f("new") == "1"
	action, tab := r.PostFormValue("action"), loopTab(f("tab"))
	again := func() {
		p.Net = s.loadNet(tok, &p)
		p.Loop, p.LoopNew, p.Tab = &edit, isNew, tab
		s.render(w, http.StatusOK, "loopbackedit.html", p)
	}
	// Another tab, without the script: the form as it was typed.
	if t, ok := strings.CutPrefix(action, "tab-"); ok {
		tab = loopTab(t)
		again()
		return
	}
	var ans configResult
	var status int
	var err error
	switch action {
	case "delete":
		status, err = s.API.Do("DELETE", path, tok, nil, &ans)
	case "save":
		status, err = s.API.Do("PUT", path, tok, edit, &ans)
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if p.result(status, err, ans) {
		http.Redirect(w, r, "/interfaces/loopback?done=saved", http.StatusSeeOther)
		return
	}
	again()
}
