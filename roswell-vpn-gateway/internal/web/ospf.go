// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"roswell-vpn-gateway/internal/bgpopt"
)

// OSPF has a page of its own per Virtual Router (D225), like BGP: tabs
// for the interfaces, the areas, redistribution and the settings of the
// instance. An interface and an area each open as a page. OSPF can be
// set up switched off and enabled later.

func ospfTab(t string) string {
	switch t {
	case "areas", "redistribution", "settings":
		return t
	}
	return "interfaces"
}

func ospfSub(t string) string {
	switch t {
	case "timers", "restart", "advanced":
		return t
	}
	return "general"
}

func ospfIfTab(t string) string {
	switch t {
	case "timers", "auth", "advanced":
		return t
	}
	return "general"
}

// ospfSources are the origins OSPF can announce routes of.
var ospfSources = []string{"connected", "static", "bgp", "kernel"}

func newOSPF() *netOSPF {
	o := &netOSPF{Redistribute: []string{}, RedMaps: map[string]string{}, Interfaces: []netOSPFIface{}, Areas: []netOSPFArea{}}
	o.tidy()
	return o
}

// tidy brings the settings of an OSPF instance, as the API gave them, to
// the form the fields show.
func (o *netOSPF) tidy() {
	fix := func(scope bgpopt.Scope, s *bgpopt.Set) {
		if *s, _ = bgpopt.Clean(scope, *s); *s == nil {
			*s = bgpopt.Set{}
		}
	}
	fix(bgpopt.ScopeOSPF, &o.Options)
	for i := range o.Areas {
		fix(bgpopt.ScopeOSPFArea, &o.Areas[i].Options)
	}
	for i := range o.Interfaces {
		fix(bgpopt.ScopeOSPFIf, &o.Interfaces[i].Options)
	}
	if o.RedMaps == nil {
		o.RedMaps = map[string]string{}
	}
}

// HasFamily reports whether the interface speaks a version of OSPF.
func (o netOSPFIface) HasFamily(f string) bool { return has(o.Families, f) }

// PassiveChoice is the interface's own setting as the form's list has it:
// passive, active, or empty for the instance's default (D389).
func (o netOSPFIface) PassiveChoice() string {
	switch {
	case o.Passive == nil:
		return ""
	case *o.Passive:
		return "passive"
	}
	return "active"
}

// Kind is the kind of an area as the choice on its page has it.
func (a netOSPFArea) Kind() string {
	switch {
	case a.Type == "stub" && a.NoSummary:
		return "stub-only"
	case a.Type == "nssa" && a.NoSummary:
		return "nssa-only"
	}
	return a.Type
}

// ospfIfForm and ospfAreaForm are an interface and an area on their pages.
type ospfIfForm struct {
	New   bool
	Index int
	netOSPFIface
}

type ospfAreaForm struct {
	New   bool
	Index int
	netOSPFArea
}

// ospfOpen loads the configuration and finds the Virtual Router; OSPF that
// is not there yet is there switched off, and nothing is saved by that.
func (s *Server) ospfOpen(tok string, p *page, name string) bool {
	p.Net = s.loadNet(tok, p)
	p.Net.tidyProfiles()
	if p.VR = vrOf(p.Net, strings.ToUpper(strings.TrimSpace(name))); p.VR == nil {
		return false
	}
	if p.VR.OSPF == nil {
		p.VR.OSPF, p.OSPFNew = newOSPF(), true
	}
	p.VR.OSPF.tidy()
	p.OSPFForm = p.VR.OSPF
	return true
}

func (s *Server) ospfSave(tok string, p *page) bool {
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/virtual-routers/"+url.PathEscape(p.VR.Name), tok, p.VR, &ans)
	return p.result(status, err, ans)
}

func ospfBack(vr, tab string) string {
	return "/routing/ospf?vr=" + url.QueryEscape(vr) + "&tab=" + tab
}

// ospfPage is OSPF of one Virtual Router.
func (s *Server) ospfPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "OSPF", "routing")
	if !ok {
		return
	}
	q := r.URL.Query()
	if !s.ospfOpen(tok, &p, q.Get("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	p.Tab, p.Sub = ospfTab(q.Get("tab")), ospfSub(q.Get("sub"))
	if q.Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	if p.Tab == "interfaces" {
		s.neighborStates(tok, p.Net)
	}
	s.render(w, http.StatusOK, "ospf.html", p)
}

func (s *Server) ospfPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "OSPF", "routing")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	if !s.ospfOpen(tok, &p, f("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	o := p.VR.OSPF
	action := r.PostFormValue("action")
	p.Tab, p.Sub = ospfTab(f("form")), ospfSub(f("sub"))
	if t, ok := strings.CutPrefix(action, "tab-"); ok {
		action, p.Sub = "show", ospfSub(t)
	}
	switch action {
	case "enable", "disable", "switch":
		o.Enabled = action == "enable"
		if action == "switch" {
			o.Enabled = f("enabled") != ""
		}
		if s.ospfSave(tok, &p) {
			http.Redirect(w, r, ospfBack(p.VR.Name, "interfaces"), http.StatusSeeOther)
			return
		}
		p.Tab, p.Sub = "settings", "general"
		s.render(w, http.StatusOK, "ospf.html", p)
		return
	case "remove":
		p.VR.OSPF = nil
		if s.ospfSave(tok, &p) {
			http.Redirect(w, r, ospfBack(p.VR.Name, "interfaces"), http.StatusSeeOther)
			return
		}
		p.VR.OSPF = o
		s.render(w, http.StatusOK, "ospf.html", p)
		return
	}
	switch p.Tab {
	case "settings":
		o.Enabled, o.RouterID = f("enabled") != "", f("router_id")
		o.Options = optRead(r, bgpopt.ScopeOSPF, "o.", nil)
	case "redistribution":
		o.Redistribute, o.RedMaps = []string{}, map[string]string{}
		for _, what := range ospfSources {
			if f("redistribute_"+what) == "" {
				continue
			}
			o.Redistribute = append(o.Redistribute, what)
			if m := f("map_" + what); m != "" {
				o.RedMaps[what] = m
			}
		}
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if action == "save" && s.ospfSave(tok, &p) {
		http.Redirect(w, r, ospfBack(p.VR.Name, p.Tab)+"&sub="+p.Sub+"&done=saved", http.StatusSeeOther)
		return
	}
	s.render(w, http.StatusOK, "ospf.html", p)
}

// ospfIfPage is the page of one interface in OSPF, or of a new one.
func (s *Server) ospfIfPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "OSPF", "routing")
	if !ok {
		return
	}
	q := r.URL.Query()
	if !s.ospfOpen(tok, &p, q.Get("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	o := p.VR.OSPF
	form := &ospfIfForm{Index: -1}
	i, err := strconv.Atoi(q.Get("index"))
	switch {
	case q.Get("new") != "":
		form.New, form.Area, form.Families, form.Options = true, "0", []string{"ipv4"}, bgpopt.Set{}
	case err == nil && i >= 0 && i < len(o.Interfaces):
		form.Index, form.netOSPFIface = i, o.Interfaces[i]
	default:
		http.Redirect(w, r, ospfBack(p.VR.Name, "interfaces"), http.StatusSeeOther)
		return
	}
	p.OSPFIf, p.Tab = form, ospfIfTab(q.Get("tab"))
	s.render(w, http.StatusOK, "ospfif.html", p)
}

func (s *Server) ospfIfPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "OSPF", "routing")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	if !s.ospfOpen(tok, &p, f("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	o := p.VR.OSPF
	back := ospfBack(p.VR.Name, "interfaces")
	action, tab := r.PostFormValue("action"), ospfIfTab(f("tab"))
	if t, ok := strings.CutPrefix(action, "tab-"); ok {
		action, tab = "show", ospfIfTab(t)
	}
	form := &ospfIfForm{New: f("new") == "1", Index: -1}
	if !form.New {
		var err error
		if form.Index, err = strconv.Atoi(f("index")); err != nil || form.Index < 0 || form.Index >= len(o.Interfaces) {
			http.Redirect(w, r, back, http.StatusSeeOther)
			return
		}
		// What the form does not hold stays: the key.
		form.netOSPFIface = o.Interfaces[form.Index]
		form.Live = nil
	}
	form.Interface, form.Area = f("interface"), f("area")
	if form.Area == "" {
		form.Area = "0"
	}
	form.Families = []string{}
	for _, fam := range []string{"ipv4", "ipv6"} {
		if f("family_"+fam) != "" {
			form.Families = append(form.Families, fam)
		}
	}
	form.Cost, form.Network, form.BFD = num(f("cost")), f("network"), f("bfd") != ""
	// Passive, Active, or neither: then the instance decides (D389).
	form.Passive, form.IsPassive = nil, false
	switch f("passive") {
	case "passive":
		yes := true
		form.Passive = &yes
	case "active":
		no := false
		form.Passive = &no
	}
	form.Hello, form.Dead = num(f("hello")), num(f("dead"))
	// A key typed replaces the one there is; the box left empty keeps it,
	// unless it is to be removed.
	if key := r.PostFormValue("key"); key != "" {
		form.Key = key
	} else if f("key_remove") != "" {
		form.Key = ""
	}
	form.KeyID, form.Algorithm = num(f("key_id")), f("algorithm")
	if form.Key == "" {
		form.KeyID, form.Algorithm = 0, ""
	}
	form.Options = optRead(r, bgpopt.ScopeOSPFIf, "o.", nil)
	form.BFD, form.Options = readBFD(r, form.Options)
	again := func() {
		p.OSPFIf, p.Tab = form, tab
		s.render(w, http.StatusOK, "ospfif.html", p)
	}
	switch action {
	case "show":
		again()
		return
	case "delete":
		if !form.New {
			o.Interfaces = append(o.Interfaces[:form.Index], o.Interfaces[form.Index+1:]...)
		}
	case "save":
		// Asked for here, so that the admin is told in words (the old form
		// let an interface without a name through).
		if form.Interface == "" {
			p.Error = "Select the interface."
			again()
			return
		}
		if len(form.Families) == 0 {
			p.Error = "Select OSPFv2 (IPv4), OSPFv3 (IPv6), or both."
			again()
			return
		}
		if form.New {
			o.Interfaces = append(o.Interfaces, form.netOSPFIface)
		} else {
			o.Interfaces[form.Index] = form.netOSPFIface
		}
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if s.ospfSave(tok, &p) {
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	s.ospfOpen(tok, &p, p.VR.Name)
	again()
}

// ospfAreaPage is the page of what is special about one area.
func (s *Server) ospfAreaPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "OSPF", "routing")
	if !ok {
		return
	}
	q := r.URL.Query()
	if !s.ospfOpen(tok, &p, q.Get("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	o := p.VR.OSPF
	form := &ospfAreaForm{Index: -1}
	i, err := strconv.Atoi(q.Get("index"))
	switch {
	case q.Get("new") != "":
		form.New, form.Ranges, form.Options = true, []string{}, bgpopt.Set{}
	case err == nil && i >= 0 && i < len(o.Areas):
		form.Index, form.netOSPFArea = i, o.Areas[i]
	default:
		http.Redirect(w, r, ospfBack(p.VR.Name, "areas"), http.StatusSeeOther)
		return
	}
	p.OSPFArea = form
	s.render(w, http.StatusOK, "ospfarea.html", p)
}

func (s *Server) ospfAreaPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "OSPF", "routing")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	if !s.ospfOpen(tok, &p, f("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	o := p.VR.OSPF
	back := ospfBack(p.VR.Name, "areas")
	form := &ospfAreaForm{New: f("new") == "1", Index: -1}
	if !form.New {
		var err error
		if form.Index, err = strconv.Atoi(f("index")); err != nil || form.Index < 0 || form.Index >= len(o.Areas) {
			http.Redirect(w, r, back, http.StatusSeeOther)
			return
		}
	}
	form.Area, form.Ranges = f("area"), listField(r, "ranges", true)
	// One choice says both the kind of area and whether the other areas'
	// routes are kept out.
	switch f("kind") {
	case "stub":
		form.Type = "stub"
	case "stub-only":
		form.Type, form.NoSummary = "stub", true
	case "nssa":
		form.Type = "nssa"
	case "nssa-only":
		form.Type, form.NoSummary = "nssa", true
	}
	form.Options = optRead(r, bgpopt.ScopeOSPFArea, "o.", nil)
	switch r.PostFormValue("action") {
	case "delete":
		if !form.New {
			o.Areas = append(o.Areas[:form.Index], o.Areas[form.Index+1:]...)
		}
	case "save":
		if form.Area == "" {
			p.Error = "Type the area as a number, or in the format of an address."
			p.OSPFArea = form
			s.render(w, http.StatusOK, "ospfarea.html", p)
			return
		}
		if form.New {
			o.Areas = append(o.Areas, form.netOSPFArea)
		} else {
			o.Areas[form.Index] = form.netOSPFArea
		}
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if s.ospfSave(tok, &p) {
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	s.ospfOpen(tok, &p, p.VR.Name)
	p.OSPFArea = form
	s.render(w, http.StatusOK, "ospfarea.html", p)
}
