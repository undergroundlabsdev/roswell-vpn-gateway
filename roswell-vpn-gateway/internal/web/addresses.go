// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"strings"
)

// Address objects and tags: the first two entries of the Objects tree.

type objAddr struct {
	Name    string   `json:"name"`
	Value   string   `json:"value"`
	Comment string   `json:"comment"`
	Tags    []string `json:"tags"`
	Kind    string   `json:"kind"`
	UsedBy  []string `json:"used_by"`
}

// KindText is the kind of the object in words.
func (a objAddr) KindText() string {
	switch a.Kind {
	case "host":
		return "host"
	case "network":
		return "network"
	case "name":
		return "host name"
	}
	return "not valid"
}

// Has reports whether the object carries a tag.
func (a objAddr) Has(tag string) bool { return has(a.Tags, tag) }

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

type objTag struct {
	Name    string   `json:"name"`
	Color   string   `json:"color"`
	Comment string   `json:"comment"`
	UsedBy  []string `json:"used_by"`
}

type objData struct {
	apiError
	Addresses []objAddr `json:"addresses"`
	Tags      []objTag  `json:"tags"`
	Colors    []string  `json:"colors"`
	Pending   bool      `json:"pending"`

	// For the pages.
	New      bool
	FormAddr objAddr
	FormTag  objTag
	// Only is the tag the list is narrowed to.
	Only string
}

// tagColor is the colour of a tag among a list of tags; gray for one that
// is not there, so that a chip is still drawn.
func tagColor(tags []objTag, name string) string {
	for _, t := range tags {
		if t.Name == name && t.Color != "" {
			return t.Color
		}
	}
	return "gray"
}

// Color is the colour of a tag.
func (d *objData) Color(name string) string { return tagColor(d.Tags, name) }

func (s *Server) loadObjects(tok string, p *page) *objData {
	d := &objData{}
	status, err := s.API.Do("GET", "/api/v1/objects", tok, nil, d)
	switch {
	case err != nil:
		p.Error = "The configuration could not be read."
	case status != http.StatusOK:
		p.Error = d.Message
	}
	p.Pending = d.Pending
	return d
}

// objectKind maps the page's address to addresses or tags.
func objectKind(r *http.Request) (kind, title, section, path, api string) {
	if strings.HasPrefix(r.URL.Path, "/objects/tags") {
		return "tag", "Tags", "tags", "/objects/tags", "/api/v1/tags/"
	}
	return "address", "Addresses", "addresses", "/objects/addresses", "/api/v1/addresses/"
}

// open puts the object named by ?edit= into the form.
func (d *objData) open(kind, name string) {
	d.New = true
	for _, a := range d.Addresses {
		if kind == "address" && a.Name == name {
			d.FormAddr, d.New = a, false
		}
	}
	for _, t := range d.Tags {
		if kind == "tag" && t.Name == name {
			d.FormTag, d.New = t, false
		}
	}
}

func (s *Server) objectsPage(w http.ResponseWriter, r *http.Request) {
	kind, title, section, _, _ := objectKind(r)
	tok, p, ok := s.authed(w, r, title, section)
	if !ok {
		return
	}
	d := s.loadObjects(tok, &p)
	d.open(kind, r.URL.Query().Get("edit"))
	d.Only = r.URL.Query().Get("tag")
	if n := map[string]string{"saved": "The change is saved to the candidate configuration.", "deleted": "The object is removed from the candidate configuration."}[r.URL.Query().Get("done")]; n != "" {
		p.Notice = n
	}
	p.Obj = d
	s.render(w, http.StatusOK, kind+".html", p)
}

func (s *Server) objectsPost(w http.ResponseWriter, r *http.Request) {
	kind, title, section, path, api := objectKind(r)
	tok, p, ok := s.action(w, r, title, section)
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	name := f("name")
	isNew := f("new") == "1"
	addr := objAddr{Name: name, Value: f("value"), Comment: f("comment"), Tags: r.PostForm["tags"]}
	if addr.Tags == nil {
		addr.Tags = []string{}
	}
	tag := objTag{Name: name, Color: f("color"), Comment: f("comment")}
	again := func() {
		d := s.loadObjects(tok, &p)
		d.New, d.FormAddr, d.FormTag = isNew, addr, tag
		p.Obj = d
		s.render(w, http.StatusOK, kind+".html", p)
	}
	var ans configResult
	switch r.PostFormValue("action") {
	case "delete":
		status, err := s.API.Do("DELETE", api+url.PathEscape(name), tok, nil, &ans)
		if p.result(status, err, ans) {
			http.Redirect(w, r, path+"?done=deleted", http.StatusSeeOther)
			return
		}
		if len(ans.Problems) > 0 {
			// It is gone, and the answer says what went with it, such as a
			// pre-shared key (D365): the list, with an empty form.
			p.Notice = "The object is removed from the candidate configuration."
			isNew, addr, tag = true, objAddr{}, objTag{}
		}
		again()
	case "save":
		if name == "" {
			p.Error = "Type a name."
			again()
			return
		}
		if isNew {
			d := s.loadObjects(tok, &page{})
			taken := false
			for _, a := range d.Addresses {
				taken = taken || (kind == "address" && a.Name == name)
			}
			for _, t := range d.Tags {
				taken = taken || (kind == "tag" && t.Name == name)
			}
			if taken {
				p.Error = "The name " + name + " is in use already. Give this object a different name, or change the name of the other object."
				again()
				return
			}
		}
		var body any = addr
		if kind == "tag" {
			body = tag
		}
		status, err := s.API.Do("PUT", api+url.PathEscape(name), tok, body, &ans)
		if p.result(status, err, ans) {
			http.Redirect(w, r, path+"?done=saved", http.StatusSeeOther)
			return
		}
		isNew = isNew && !ans.Saved
		again()
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
	}
}
