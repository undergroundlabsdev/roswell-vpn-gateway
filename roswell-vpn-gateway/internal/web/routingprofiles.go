// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"strings"

	"roswell-vpn-gateway/internal/bgpopt"
)

// BGP Peer Profiles and BFD Profiles are items of Routing Profiles
// (D214): a list each, and a page for one profile.

const (
	peerProfilesPath = "/routing-profiles/bgp-peer-profiles"
	bfdProfilesPath  = "/routing-profiles/bfd-profiles"
)

func (s *Server) peerProfilesPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "BGP Peer Profiles", "bgp-peer-profiles")
	if !ok {
		return
	}
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.Net = s.loadNet(tok, &p)
	p.Net.tidyProfiles()
	s.render(w, http.StatusOK, "peerprofiles.html", p)
}

// peerProfilePage is the page of one BGP peer profile, or of a new one.
func (s *Server) peerProfilePage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "BGP Peer Profile", "bgp-peer-profiles")
	if !ok {
		return
	}
	p.Net = s.loadNet(tok, &p)
	p.Net.tidyProfiles()
	q := r.URL.Query()
	form := &peerForm{IsProfile: true, Index: -1}
	if q.Get("new") != "" {
		form.New, form.Enabled = true, true
		form.Options, form.IPv4, form.IPv6 = bgpopt.Set{}, bgpopt.Set{}, bgpopt.Set{}
	} else if g := p.Net.peerProfile(q.Get("name")); g != nil {
		form.Name, form.Comment, form.UsedBy, form.netPeer = g.Name, g.Comment, g.UsedBy, g.netPeer
	} else {
		http.Redirect(w, r, peerProfilesPath, http.StatusSeeOther)
		return
	}
	p.Peer, p.Tab = form, peerTab(q.Get("tab"))
	s.render(w, http.StatusOK, "bgppeer.html", p)
}

func (s *Server) peerProfilePost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "BGP Peer Profile", "bgp-peer-profiles")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	p.Net = s.loadNet(tok, &p)
	p.Net.tidyProfiles()
	action, tab := r.PostFormValue("action"), peerTab(f("tab"))
	if t, ok := strings.CutPrefix(action, "tab-"); ok {
		action, tab = "show", peerTab(t)
	}
	form := &peerForm{IsProfile: true, New: f("new") == "1", Index: -1, Name: f("name")}
	if !form.New {
		g := p.Net.peerProfile(form.Name)
		if g == nil {
			http.Redirect(w, r, peerProfilesPath, http.StatusSeeOther)
			return
		}
		// What the form does not hold stays: the password.
		form.UsedBy, form.netPeer = g.UsedBy, g.netPeer
	}
	peerRead(r, form)
	again := func() {
		p.Peer, p.Tab = form, tab
		s.render(w, http.StatusOK, "bgppeer.html", p)
	}
	path := "/api/v1/bgp-peer-profiles/" + url.PathEscape(form.Name)
	var ans configResult
	var status int
	var err error
	switch action {
	case "show":
		again()
		return
	case "delete":
		status, err = s.API.Do("DELETE", path, tok, nil, &ans)
	case "save":
		if form.New && p.Net.peerProfile(form.Name) != nil {
			p.Error = "There is a BGP peer profile of that name already."
			again()
			return
		}
		status, err = s.API.Do("PUT", path, tok, netPeerProfile{Name: form.Name, Comment: form.Comment, netPeer: form.netPeer}, &ans)
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if p.result(status, err, ans) {
		http.Redirect(w, r, peerProfilesPath+"?done=saved", http.StatusSeeOther)
		return
	}
	again()
}

func (s *Server) bfdProfilesPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "BFD Profiles", "bfd-profiles")
	if !ok {
		return
	}
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.Net = s.loadNet(tok, &p)
	p.Net.tidyProfiles()
	s.render(w, http.StatusOK, "bfdprofiles.html", p)
}

// bfdForm is a BFD profile on its page.
type bfdForm struct {
	New bool
	netBFD
}

func (s *Server) bfdProfilePage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "BFD Profile", "bfd-profiles")
	if !ok {
		return
	}
	p.Net = s.loadNet(tok, &p)
	p.Net.tidyProfiles()
	q := r.URL.Query()
	form := &bfdForm{}
	if q.Get("new") != "" {
		form.New, form.Options = true, bgpopt.Set{}
		// A new profile can start as a copy of another, a built-in one too.
		for _, f := range p.Net.BFDProfiles {
			if f.Name == q.Get("from") {
				form.Options, form.Comment = f.Options, "copy of "+f.Name
			}
		}
	} else {
		for _, f := range p.Net.BFDProfiles {
			if f.Name == q.Get("name") {
				form.netBFD = f
			}
		}
		if form.Name == "" {
			http.Redirect(w, r, bfdProfilesPath, http.StatusSeeOther)
			return
		}
	}
	p.BFDForm = form
	s.render(w, http.StatusOK, "bfdprofile.html", p)
}

func (s *Server) bfdProfilePost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "BFD Profile", "bfd-profiles")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	p.Net = s.loadNet(tok, &p)
	p.Net.tidyProfiles()
	form := &bfdForm{New: f("new") == "1"}
	form.Name, form.Comment = f("name"), f("comment")
	form.Options = optRead(r, bgpopt.ScopeBFD, "o.", nil)
	exists := false
	for _, old := range p.Net.BFDProfiles {
		if old.Name == form.Name {
			exists, form.UsedBy = true, old.UsedBy
		}
	}
	_ = exists
	path := "/api/v1/bfd-profiles/" + url.PathEscape(form.Name)
	var ans configResult
	var status int
	var err error
	switch r.PostFormValue("action") {
	case "delete":
		status, err = s.API.Do("DELETE", path, tok, nil, &ans)
	case "save":
		if form.New && exists {
			p.Error = "There is a BFD profile of that name already."
			p.BFDForm = form
			s.render(w, http.StatusOK, "bfdprofile.html", p)
			return
		}
		status, err = s.API.Do("PUT", path, tok, netBFD{Name: form.Name, Comment: form.Comment, Options: form.Options}, &ans)
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if p.result(status, err, ans) {
		http.Redirect(w, r, bfdProfilesPath+"?done=saved", http.StatusSeeOther)
		return
	}
	p.BFDForm = form
	s.render(w, http.StatusOK, "bfdprofile.html", p)
}
