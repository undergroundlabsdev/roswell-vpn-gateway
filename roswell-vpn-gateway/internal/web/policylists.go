// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"roswell-vpn-gateway/internal/bgpopt"
)

// Route maps, AS path lists and community lists (D227): a list of each
// under Routing Profiles, a page for one, and for a route map a page for
// each of its rules.

// netBGPList is an AS path list or a community list.
type netBGPList struct {
	Name    string         `json:"name"`
	Comment string         `json:"comment"`
	Kind    string         `json:"kind,omitempty"`
	Regex   bool           `json:"regex,omitempty"`
	Entries []netListEntry `json:"entries"`
	UsedBy  []string       `json:"used_by"`
}

type netListEntry struct {
	Action string `json:"action"`
	Value  string `json:"value"`
}

// Lines writes the entries one per line, as the page edits them: the
// value, with "deny" before it when the entry denies.
func (l netBGPList) Lines() []string {
	out := make([]string, 0, len(l.Entries))
	for _, e := range l.Entries {
		if e.Action == "deny" {
			out = append(out, "deny "+e.Value)
		} else {
			out = append(out, e.Value)
		}
	}
	return out
}

// KindText names the kind of a community list.
func (l netBGPList) KindText() string {
	t := map[string]string{"standard": "Standard", "large": "Large", "extended": "Extended"}[l.Kind]
	if l.Regex {
		t += ", regular expressions"
	}
	return t
}

// bgpListForm is one list on its page. AS says which of the two it is.
type bgpListForm struct {
	AS, New bool
	netBGPList
}

// What differs between the two kinds of list.
func (f *bgpListForm) Word() string {
	if f.AS {
		return "AS path list"
	}
	return "community list"
}
func (f *bgpListForm) Title() string {
	if f.AS {
		return "AS Path Lists"
	}
	return "Community Lists"
}
func (f *bgpListForm) Path() string {
	if f.AS {
		return "/routing-profiles/as-path-list"
	}
	return "/routing-profiles/community-list"
}

func listKind(r *http.Request) (as bool, title, section string) {
	if strings.HasPrefix(r.URL.Path, "/routing-profiles/as-path") {
		return true, "AS Path Lists", "as-path-lists"
	}
	return false, "Community Lists", "community-lists"
}

func (s *Server) bgpListsPage(w http.ResponseWriter, r *http.Request) {
	as, title, section := listKind(r)
	tok, p, ok := s.authed(w, r, title, section)
	if !ok {
		return
	}
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.Net = s.loadNet(tok, &p)
	p.BGPList = &bgpListForm{AS: as}
	s.render(w, http.StatusOK, "bgplists.html", p)
}

func (d *netData) bgpList(as bool, name string) *netBGPList {
	lists := d.CommunityLists
	if as {
		lists = d.ASPathLists
	}
	for i := range lists {
		if lists[i].Name == name {
			return &lists[i]
		}
	}
	return nil
}

func (s *Server) bgpListPage(w http.ResponseWriter, r *http.Request) {
	as, title, section := listKind(r)
	tok, p, ok := s.authed(w, r, title, section)
	if !ok {
		return
	}
	p.Net = s.loadNet(tok, &p)
	form := &bgpListForm{AS: as}
	if r.URL.Query().Get("new") != "" {
		form.New, form.Kind = true, "standard"
	} else if l := p.Net.bgpList(as, r.URL.Query().Get("name")); l != nil {
		form.netBGPList = *l
	} else {
		http.Redirect(w, r, form.Path()+"s", http.StatusSeeOther)
		return
	}
	p.BGPList = form
	s.render(w, http.StatusOK, "bgplist.html", p)
}

func (s *Server) bgpListPost(w http.ResponseWriter, r *http.Request) {
	as, title, section := listKind(r)
	tok, p, ok := s.action(w, r, title, section)
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	p.Net = s.loadNet(tok, &p)
	form := &bgpListForm{AS: as, New: f("new") == "1"}
	form.Name, form.Comment, form.Kind, form.Regex = f("name"), f("comment"), f("kind"), f("regex") != ""
	old := p.Net.bgpList(as, form.Name)
	if old != nil {
		form.UsedBy = old.UsedBy
		if !form.New {
			// The kind of a list that exists is not changed: rules name it.
			form.Kind = old.Kind
		}
	}
	for _, line := range r.PostForm["entries"] {
		line = strings.Join(strings.Fields(line), " ")
		if line == "" {
			continue
		}
		e := netListEntry{Action: "permit", Value: line}
		if v, deny := strings.CutPrefix(line, "deny "); deny {
			e = netListEntry{Action: "deny", Value: v}
		} else if v, permit := strings.CutPrefix(line, "permit "); permit {
			e.Value = v
		}
		form.Entries = append(form.Entries, e)
	}
	api := "/api/v1/community-lists/"
	if as {
		api, form.Kind, form.Regex = "/api/v1/as-path-lists/", "", false
	}
	api += url.PathEscape(form.Name)
	var ans configResult
	var status int
	var err error
	switch r.PostFormValue("action") {
	case "delete":
		status, err = s.API.Do("DELETE", api, tok, nil, &ans)
	case "save":
		switch {
		case form.Name == "":
			p.Error = "Give the " + form.Word() + " a name."
		case form.New && old != nil:
			p.Error = "There is " + map[bool]string{true: "an ", false: "a "}[as] + form.Word() + " of that name already."
		case len(form.Entries) == 0:
			p.Error = "Add an entry."
		}
		if p.Error != "" {
			p.BGPList = form
			s.render(w, http.StatusOK, "bgplist.html", p)
			return
		}
		status, err = s.API.Do("PUT", api, tok, form.netBGPList, &ans)
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if p.result(status, err, ans) {
		http.Redirect(w, r, form.Path()+"s?done=saved", http.StatusSeeOther)
		return
	}
	p.BGPList = form
	s.render(w, http.StatusOK, "bgplist.html", p)
}

// ---- Route maps ----------------------------------------------------------

const routeMapsPath = "/routing-profiles/route-maps"

func mapPath(name string) string { return "/routing-profiles/route-map?name=" + url.QueryEscape(name) }

// Matches says in words what the routes of a rule are, and Sets what the
// rule changes: the few things a rule always had, then every further
// setting by its name.
func (r netRouteRule) Matches() []string {
	var out []string
	if r.PrefixList != "" {
		out = append(out, "Prefix List: "+r.PrefixList)
	}
	if r.Community != "" {
		out = append(out, "Community: "+r.Community)
	}
	if r.OriginAS != 0 {
		out = append(out, fmt.Sprintf("Origin AS: %d", r.OriginAS))
	}
	if r.ThroughAS != 0 {
		out = append(out, fmt.Sprintf("Transit AS: %d", r.ThroughAS))
	}
	return append(out, r.said("match")...)
}

func (r netRouteRule) Sets() []string {
	var out []string
	if r.LocalPreference > 0 {
		out = append(out, fmt.Sprintf("Local Preference: %d", r.LocalPreference))
	}
	if r.Metric != nil {
		out = append(out, fmt.Sprintf("Metric: %d", *r.Metric))
	}
	if len(r.Prepend) > 0 {
		out = append(out, "AS Path Prepend: "+r.PrependText())
	}
	if len(r.Communities) > 0 {
		verb := "Communities added: "
		if r.ReplaceComms {
			verb = "Communities replaced by: "
		}
		out = append(out, verb+strings.Join(r.Communities, " "))
	}
	return append(out, r.said("set")...)
}

// Flow says what happens after a match, when not the usual.
func (r netRouteRule) Flow() []string { return r.said("flow") }

func (r netRouteRule) said(tab string) []string {
	var out []string
	for _, o := range bgpopt.Options(bgpopt.ScopeRouteMap) {
		if o.Tab != tab || !r.Options.Has(o.Key) || o.When != "" {
			continue
		}
		text := o.Label
		switch o.Kind {
		case bgpopt.Bool:
		case bgpopt.Enum:
			v := r.Options.Str(o.Key)
			for _, c := range o.Choices {
				if c.Value == v {
					v = c.Label
				}
			}
			text += ": " + v
		default:
			text += ": " + r.Options.Show(o.Key)
		}
		// What hangs on the setting is said with it.
		for _, d := range bgpopt.Options(bgpopt.ScopeRouteMap) {
			if d.When == o.Key && r.Options.Has(d.Key) {
				if d.Kind == bgpopt.Bool {
					text += ", " + strings.ToLower(d.Label)
				} else {
					text += " " + r.Options.Show(d.Key)
				}
			}
		}
		out = append(out, text)
	}
	return out
}

// PrependList is the AS numbers to prepend, one a line of the list box.
func (r netRouteRule) PrependList() []string {
	s := make([]string, len(r.Prepend))
	for i, as := range r.Prepend {
		s[i] = strconv.FormatUint(uint64(as), 10)
	}
	return s
}

func (r netRouteRule) PrependText() string {
	s := make([]string, len(r.Prepend))
	for i, as := range r.Prepend {
		s[i] = strconv.FormatUint(uint64(as), 10)
	}
	return strings.Join(s, " ")
}

func (r netRouteRule) Deny() bool { return r.Action == "deny" }

// mapForm is a route map on its page; ruleForm one of its rules.
type mapForm struct {
	New bool
	netRouteMap
}

type ruleForm struct {
	New        bool   // the rule is being added
	NewMap     bool   // and the route map with it
	Map        string // the route map's name
	MapComment string
	Index      int // where the rule is, from 0
	Place      int // where it goes, from 1
	Count      int // rules the route map has
	netRouteRule
}

// MaxPlace is the last position the rule can take.
func (f ruleForm) MaxPlace() int {
	if f.New {
		return f.Count + 1
	}
	return f.Count
}

func (s *Server) routeMapsPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Route Maps", "route-maps")
	if !ok {
		return
	}
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.Net = s.loadNet(tok, &p)
	s.render(w, http.StatusOK, "routemaps.html", p)
}

func (d *netData) routeMap(name string) *netRouteMap {
	for i := range d.RouteMaps {
		if d.RouteMaps[i].Name == name {
			// Settings as they come from the API are brought to the form
			// of their kind (a number is a number).
			for j := range d.RouteMaps[i].Rules {
				o := &d.RouteMaps[i].Rules[j].Options
				if *o, _ = bgpopt.Clean(bgpopt.ScopeRouteMap, *o); *o == nil {
					*o = bgpopt.Set{}
				}
			}
			return &d.RouteMaps[i]
		}
	}
	return nil
}

func (s *Server) routeMapPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Route Map", "route-maps")
	if !ok {
		return
	}
	p.Net = s.loadNet(tok, &p)
	q := r.URL.Query()
	form := &mapForm{}
	if q.Get("new") != "" {
		form.New = true
	} else if m := p.Net.routeMap(q.Get("name")); m != nil {
		form.netRouteMap = *m
	} else {
		http.Redirect(w, r, routeMapsPath, http.StatusSeeOther)
		return
	}
	if q.Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.MapForm = form
	s.render(w, http.StatusOK, "routemap.html", p)
}

func (s *Server) routeMapPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Route Map", "route-maps")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	p.Net = s.loadNet(tok, &p)
	form := &mapForm{New: f("new") == "1"}
	form.Name, form.Comment = f("name"), f("comment")
	old := p.Net.routeMap(form.Name)
	again := func() {
		p.MapForm = form
		s.render(w, http.StatusOK, "routemap.html", p)
	}
	api := "/api/v1/route-maps/" + url.PathEscape(form.Name)
	var ans configResult
	var status int
	var err error
	switch r.PostFormValue("action") {
	case "delete":
		status, err = s.API.Do("DELETE", api, tok, nil, &ans)
	case "save":
		if form.New {
			// A route map exists once it has a rule: the name goes on to
			// the page of its first rule.
			switch {
			case form.Name == "":
				p.Error = "Give the route map a name."
			case old != nil:
				p.Error = "There is a route map of that name already."
			}
			if p.Error != "" {
				again()
				return
			}
			http.Redirect(w, r, "/routing-profiles/route-map/rule?name="+url.QueryEscape(form.Name)+"&new=1&comment="+url.QueryEscape(form.Comment), http.StatusSeeOther)
			return
		}
		if old == nil {
			http.Redirect(w, r, routeMapsPath, http.StatusSeeOther)
			return
		}
		form.Rules, form.UsedBy = old.Rules, old.UsedBy
		status, err = s.API.Do("PUT", api, tok, form.netRouteMap, &ans)
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if p.result(status, err, ans) {
		http.Redirect(w, r, routeMapsPath+"?done=saved", http.StatusSeeOther)
		return
	}
	if old != nil {
		form.Rules, form.UsedBy = old.Rules, old.UsedBy
	}
	again()
}

func ruleTab(t string) string {
	switch t {
	case "match", "set", "flow":
		return t
	}
	return "general"
}

func (s *Server) routeRulePage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Route Map Rule", "route-maps")
	if !ok {
		return
	}
	p.Net = s.loadNet(tok, &p)
	q := r.URL.Query()
	form := &ruleForm{Map: q.Get("name"), Index: -1}
	m := p.Net.routeMap(form.Map)
	switch {
	case q.Get("new") != "":
		form.New, form.Action, form.Options = true, "permit", bgpopt.Set{}
		if m == nil {
			form.NewMap, form.MapComment = true, q.Get("comment")
		} else {
			form.Count = len(m.Rules)
		}
		form.Place = form.Count + 1
	case m != nil:
		i, err := strconv.Atoi(q.Get("index"))
		if err != nil || i < 0 || i >= len(m.Rules) {
			http.Redirect(w, r, mapPath(form.Map), http.StatusSeeOther)
			return
		}
		form.Index, form.Place, form.Count, form.netRouteRule = i, i+1, len(m.Rules), m.Rules[i]
	default:
		http.Redirect(w, r, routeMapsPath, http.StatusSeeOther)
		return
	}
	if form.Map == "" {
		http.Redirect(w, r, routeMapsPath, http.StatusSeeOther)
		return
	}
	p.RuleForm, p.Tab = form, ruleTab(q.Get("tab"))
	s.render(w, http.StatusOK, "routemaprule.html", p)
}

func (s *Server) routeRulePost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Route Map Rule", "route-maps")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	p.Net = s.loadNet(tok, &p)
	action, tab := r.PostFormValue("action"), ruleTab(f("tab"))
	if t, ok := strings.CutPrefix(action, "tab-"); ok {
		action, tab = "show", ruleTab(t)
	}
	form := &ruleForm{Map: f("name"), New: f("new") == "1", Index: -1, MapComment: f("comment")}
	m := p.Net.routeMap(form.Map)
	if m == nil {
		if !form.New || form.Map == "" {
			http.Redirect(w, r, routeMapsPath, http.StatusSeeOther)
			return
		}
		form.NewMap = true
		m = &netRouteMap{Name: form.Map, Comment: form.MapComment}
	}
	form.Count = len(m.Rules)
	if !form.New {
		i, err := strconv.Atoi(f("index"))
		if err != nil || i < 0 || i >= len(m.Rules) {
			http.Redirect(w, r, mapPath(form.Map), http.StatusSeeOther)
			return
		}
		form.Index = i
	}
	again := func() {
		p.RuleForm, p.Tab = form, tab
		s.render(w, http.StatusOK, "routemaprule.html", p)
	}
	// The form.
	ru := &form.netRouteRule
	ru.Action = "permit"
	if f("rule_action") == "deny" {
		ru.Action = "deny"
	}
	ru.PrefixList, ru.Community = f("match_prefix_list"), f("community")
	ru.Prepend, ru.Communities = []uint32{}, strings.Fields(strings.ReplaceAll(f("set_communities"), ",", " "))
	if ru.Communities == nil {
		ru.Communities = []string{}
	}
	// Add to the communities of the route, or replace them (D390); the
	// field of the form of before is read too.
	ru.ReplaceComms = (f("communities_mode") == "replace" || f("replace_communities") != "") && len(ru.Communities) > 0
	number := func(field, what string, min uint64) (uint32, bool) {
		v := f(field)
		if v == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || n < min {
			if p.Error == "" {
				p.Error = fmt.Sprintf("%s must be a number from %d to 4294967295.", what, min)
			}
			return 0, false
		}
		return uint32(n), true
	}
	ru.LocalPreference, _ = number("local_preference", "The local preference", 1)
	if n, set := number("metric", "The metric", 0); set {
		ru.Metric = &n
	}
	ru.OriginAS, _ = number("origin_as", "An AS number", 1)
	ru.ThroughAS, _ = number("through_as", "An AS number", 1)
	for _, v := range strings.Fields(strings.ReplaceAll(strings.Join(listField(r, "prepend", false), " "), ",", " ")) {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			if p.Error == "" {
				p.Error = "Type the AS numbers to prepend as numbers, one on each line."
			}
			break
		}
		ru.Prepend = append(ru.Prepend, uint32(n))
	}
	ru.Options = optRead(r, bgpopt.ScopeRouteMap, "o.", nil)
	form.Place = form.Count + 1
	if !form.New {
		form.Place = form.Index + 1
	}
	if v := f("place"); v != "" {
		n, err := strconv.Atoi(v)
		max := form.Count
		if form.New {
			max++
		}
		if err != nil || n < 1 || n > max {
			if p.Error == "" {
				p.Error = fmt.Sprintf("The position must be a number from 1 to %d.", max)
			}
		} else {
			form.Place = n
		}
	}
	if action == "show" {
		p.Error = ""
		again()
		return
	}
	rules := append([]netRouteRule(nil), m.Rules...)
	switch action {
	case "delete":
		if form.New {
			http.Redirect(w, r, mapPath(form.Map), http.StatusSeeOther)
			return
		}
		if len(rules) == 1 {
			p.Error = "A route map must have at least one rule. To remove the last rule, delete the route map."
			again()
			return
		}
		rules = append(rules[:form.Index], rules[form.Index+1:]...)
	case "save":
		if p.Error != "" {
			again()
			return
		}
		if !form.New {
			rules = append(rules[:form.Index], rules[form.Index+1:]...)
		}
		at := form.Place - 1
		rules = append(rules[:at], append([]netRouteRule{*ru}, rules[at:]...)...)
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/route-maps/"+url.PathEscape(m.Name), tok, netRouteMap{Name: m.Name, Comment: m.Comment, Rules: rules}, &ans)
	if p.result(status, err, ans) {
		http.Redirect(w, r, mapPath(m.Name)+"&done=saved", http.StatusSeeOther)
		return
	}
	again()
}
