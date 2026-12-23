// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"roswell-vpn-gateway/internal/bgpopt"
	"strconv"
	"strings"
)

type netPrefixList struct {
	Name    string           `json:"name"`
	Comment string           `json:"comment"`
	Entries []netPrefixEntry `json:"entries"`
	UsedBy  []string         `json:"used_by"`
}

type netPrefixEntry struct {
	Action string `json:"action"`
	Prefix string `json:"prefix"`
	GE     int    `json:"ge"`
	LE     int    `json:"le"`
}

// Words says which networks the entry fits.
func (e netPrefixEntry) Words() string {
	max := 32
	if strings.Contains(e.Prefix, ":") {
		max = 128
	}
	switch {
	case e.GE == 0 && e.LE == 0:
		return "only this network"
	case e.GE == 0:
		return fmt.Sprintf("this network and the networks inside it, down to /%d", e.LE)
	case e.GE == e.LE:
		return fmt.Sprintf("the networks of length /%d inside it", e.GE)
	case e.LE == 0:
		return fmt.Sprintf("the networks inside it, from /%d to /%d", e.GE, max)
	}
	return fmt.Sprintf("the networks inside it, from /%d to /%d", e.GE, e.LE)
}

type netRouteMap struct {
	Name    string         `json:"name"`
	Comment string         `json:"comment"`
	Rules   []netRouteRule `json:"rules"`
	UsedBy  []string       `json:"used_by"`
}

type netRouteRule struct {
	Action          string     `json:"action"`
	PrefixList      string     `json:"match_prefix_list"`
	LocalPreference uint32     `json:"set_local_preference"`
	Metric          *uint32    `json:"set_metric"`
	Prepend         []uint32   `json:"set_as_path_prepend"`
	Community       string     `json:"match_community"`
	OriginAS        uint32     `json:"match_origin_as"`
	ThroughAS       uint32     `json:"match_through_as"`
	Communities     []string   `json:"set_communities"`
	ReplaceComms    bool       `json:"replace_communities"`
	Options         bgpopt.Set `json:"options"`
}

// Line writes an entry as the page edits it, in the notation every router
// uses: the network, then "ge" and "le" with a length, and "deny" before
// it when the entry takes its networks out of the list.
func (e netPrefixEntry) Line() string {
	line := e.Prefix
	if e.Action == "deny" {
		line = "deny " + line
	}
	if e.GE > 0 {
		line += fmt.Sprintf(" ge %d", e.GE)
	}
	if e.LE > 0 {
		line += fmt.Sprintf(" le %d", e.LE)
	}
	return line
}

// Lines are the entries of a list, one per line.
func (l netPrefixList) Lines() []string {
	out := make([]string, 0, len(l.Entries))
	for _, e := range l.Entries {
		out = append(out, e.Line())
	}
	return out
}

// prefixLine reads a line back: [permit|deny] network [ge n] [le n].
func prefixLine(line string) (netPrefixEntry, string) {
	e := netPrefixEntry{Action: "permit"}
	w := strings.Fields(line)
	if len(w) > 0 && (w[0] == "permit" || w[0] == "deny") {
		e.Action, w = w[0], w[1:]
	}
	if len(w) == 0 || len(w)%2 == 0 {
		return e, fmt.Sprintf("%q: type a network, then ge or le and a length, for example 10.2.0.0/16 le 24.", line)
	}
	e.Prefix = w[0]
	for i := 1; i < len(w); i += 2 {
		n, err := strconv.Atoi(strings.TrimPrefix(w[i+1], "/"))
		if err != nil || n < 1 || n > 128 {
			return e, fmt.Sprintf("%q: %s is not a prefix length.", line, w[i+1])
		}
		switch w[i] {
		case "ge":
			e.GE = n
		case "le":
			e.LE = n
		default:
			return e, fmt.Sprintf("%q: after the network, type ge or le, not %s.", line, w[i])
		}
	}
	return e, ""
}

// prefixForm is a prefix list on its page (D229).
type prefixForm struct {
	New bool
	netPrefixList
	// Typed holds the lines as typed, when one of them could not be read.
	Typed []string
}

// Shown are the lines the page shows.
func (f *prefixForm) Shown() []string {
	if f.Typed != nil {
		return f.Typed
	}
	return f.Lines()
}

const prefixListsPath = "/routing-profiles/prefix-lists"

func (s *Server) prefixListsPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Prefix Lists", "prefix-lists")
	if !ok {
		return
	}
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.Net = s.loadNet(tok, &p)
	s.render(w, http.StatusOK, "prefixlists.html", p)
}

func (d *netData) prefixList(name string) *netPrefixList {
	for i := range d.PrefixLists {
		if d.PrefixLists[i].Name == name {
			return &d.PrefixLists[i]
		}
	}
	return nil
}

func (s *Server) prefixListPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Prefix List", "prefix-lists")
	if !ok {
		return
	}
	p.Net = s.loadNet(tok, &p)
	form := &prefixForm{}
	if r.URL.Query().Get("new") != "" {
		form.New = true
	} else if l := p.Net.prefixList(r.URL.Query().Get("name")); l != nil {
		form.netPrefixList = *l
	} else {
		http.Redirect(w, r, prefixListsPath, http.StatusSeeOther)
		return
	}
	p.PrefixForm = form
	s.render(w, http.StatusOK, "prefixlist.html", p)
}

func (s *Server) prefixListPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Prefix List", "prefix-lists")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	p.Net = s.loadNet(tok, &p)
	form := &prefixForm{New: f("new") == "1"}
	form.Name, form.Comment = f("name"), f("comment")
	old := p.Net.prefixList(form.Name)
	if old != nil {
		form.UsedBy = old.UsedBy
	}
	again := func() {
		p.PrefixForm = form
		s.render(w, http.StatusOK, "prefixlist.html", p)
	}
	api := "/api/v1/prefix-lists/" + url.PathEscape(form.Name)
	var ans configResult
	var status int
	var err error
	switch r.PostFormValue("action") {
	case "delete":
		status, err = s.API.Do("DELETE", api, tok, nil, &ans)
	case "save":
		for _, line := range r.PostForm["entries"] {
			if line = strings.Join(strings.Fields(line), " "); line == "" {
				continue
			}
			form.Typed = append(form.Typed, line)
			e, bad := prefixLine(line)
			if bad != "" && p.Error == "" {
				p.Error = bad
			}
			form.Entries = append(form.Entries, e)
		}
		switch {
		case p.Error != "":
		case form.Name == "":
			p.Error = "Give the prefix list a name."
		case form.New && old != nil:
			p.Error = "There is a prefix list of that name already."
		case len(form.Entries) == 0:
			p.Error = "Add an entry."
		}
		if p.Error != "" {
			again()
			return
		}
		status, err = s.API.Do("PUT", api, tok, form.netPrefixList, &ans)
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if p.result(status, err, ans) {
		http.Redirect(w, r, prefixListsPath+"?done=saved", http.StatusSeeOther)
		return
	}
	again()
}
