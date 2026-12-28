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

// BGP has a page of its own per Virtual Router (D211), with a tab for
// each part: the neighbors, the
// networks, redistribution, and the settings of the instance. A neighbor,
// a peer group, a network, an aggregate and an address range each open
// as a page.

func bgpTab(t string) string {
	switch t {
	case "networks", "redistribution", "settings":
		return t
	}
	return "neighbors"
}

func subTab(t string) string {
	switch t {
	case "timers", "restart", "bestpath", "reflection", "dampening", "policy", "advanced":
		return t
	}
	return "general"
}

func peerTab(t string) string {
	switch t {
	case "session", "timers", "capabilities", "ipv4", "ipv6":
		return t
	}
	return "general"
}

func num(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// vrOf finds a Virtual Router of the loaded configuration.
func vrOf(d *netData, name string) *netVR {
	for i := range d.VRs {
		if d.VRs[i].Name == name {
			return &d.VRs[i]
		}
	}
	return nil
}

// newBGP is BGP as it is before anything is set: switched off.
func newBGP() *netBGP {
	b := &netBGP{Networks: []netEntry{}, Aggregates: []netEntry{}, Redistribute: []string{}, Neighbors: []netNeighbor{}}
	b.tidy()
	return b
}

// redSources are the origins BGP can announce routes of.
var redSources = []string{"connected", "static", "ospf", "kernel", "local"}

// peerForm is a neighbor, or a BGP peer profile, on its page.
type peerForm struct {
	IsProfile bool
	New       bool
	Index     int
	Name      string // of a profile
	Comment   string // of a profile
	UsedBy    []string
	netNeighbor
}

// entryForm is a network or an aggregate on its page.
type entryForm struct {
	Kind  string // network, aggregate, range
	New   bool
	Index int
	netEntry
}

// Scope is the scope of the settings of the entry.
func (e entryForm) Scope() string {
	if e.Kind == "aggregate" {
		return string(bgpopt.ScopeAggregate)
	}
	return string(bgpopt.ScopeNetwork)
}

// bgpOpen loads the configuration and finds the Virtual Router; BGP that
// is not there yet is there switched off, and nothing is saved by that.
func (s *Server) bgpOpen(tok string, p *page, name string) bool {
	p.Net = s.loadNet(tok, p)
	p.Net.tidyProfiles()
	if p.VR = vrOf(p.Net, strings.ToUpper(strings.TrimSpace(name))); p.VR == nil {
		return false
	}
	if p.VR.BGP == nil {
		p.VR.BGP, p.BGPNew = newBGP(), true
	}
	p.VR.BGP.tidy()
	p.BGPForm = p.VR.BGP
	return true
}

// bgpSave sends the Virtual Router with its BGP as the page has it.
func (s *Server) bgpSave(tok string, p *page) bool {
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/virtual-routers/"+url.PathEscape(p.VR.Name), tok, p.VR, &ans)
	return p.result(status, err, ans)
}

func bgpBack(vr, tab string) string {
	return "/routing/bgp?vr=" + url.QueryEscape(vr) + "&tab=" + tab
}

// bgpPage is BGP of one Virtual Router.
func (s *Server) bgpPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "BGP", "routing")
	if !ok {
		return
	}
	q := r.URL.Query()
	if !s.bgpOpen(tok, &p, q.Get("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	// The routes of a neighbor are on the status pages now (D226).
	if nb := strings.TrimSpace(q.Get("neighbor")); nb != "" {
		http.Redirect(w, r, "/routing/bgp/status?vr="+url.QueryEscape(p.VR.Name)+"&neighbor="+url.QueryEscape(nb)+"&tab=routes", http.StatusSeeOther)
		return
	}
	p.Tab, p.Sub = bgpTab(q.Get("tab")), subTab(q.Get("sub"))
	// A Virtual Router with no BGP yet opens on the settings, where the
	// Local AS is: BGP does not run without it (D390).
	if p.BGPNew && q.Get("tab") == "" {
		p.Tab = "settings"
	}
	if p.Tab == "networks" {
		// Network has its own parts (D256): what is announced, the
		// aggregates, and the routing daemon's detail of the routes.
		p.Sub = networkSub(q.Get("sub"))
		if p.Sub == "detail" {
			d := &bgpDetail{}
			if status, err := s.API.Do("GET", "/api/v1/bgp-detail?vr="+url.QueryEscape(p.VR.Name), tok, nil, d); err == nil && status == http.StatusOK {
				p.BGPDetail = d
			}
		}
	}
	if q.Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	if p.Tab == "neighbors" {
		s.neighborStates(tok, p.Net)
	}
	s.render(w, http.StatusOK, "bgp.html", p)
}

func (s *Server) bgpPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "BGP", "routing")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	if !s.bgpOpen(tok, &p, f("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	b := p.VR.BGP
	action := r.PostFormValue("action")
	p.Tab, p.Sub = bgpTab(f("form")), subTab(f("sub"))
	if t, ok := strings.CutPrefix(action, "tab-"); ok {
		action, p.Sub = "show", subTab(t)
	}
	switch action {
	case "enable", "disable", "switch":
		// From the list of neighbors: only the switch changes.
		b.Enabled = action == "enable"
		if action == "switch" {
			b.Enabled = f("enabled") != ""
		}
		if s.bgpSave(tok, &p) {
			http.Redirect(w, r, bgpBack(p.VR.Name, "neighbors"), http.StatusSeeOther)
			return
		}
		p.Tab, p.Sub = "settings", "general"
		s.render(w, http.StatusOK, "bgp.html", p)
		return
	case "remove":
		p.VR.BGP = nil
		if s.bgpSave(tok, &p) {
			http.Redirect(w, r, bgpBack(p.VR.Name, "neighbors"), http.StatusSeeOther)
			return
		}
		p.VR.BGP = b
		s.render(w, http.StatusOK, "bgp.html", p)
		return
	}
	switch p.Tab {
	case "settings":
		asn, _ := strconv.ParseUint(f("asn"), 10, 32)
		b.Enabled, b.ASN, b.RouterID = f("enabled") != "", uint32(asn), f("router_id")
		b.Keepalive, b.Hold = num(f("keepalive")), num(f("hold"))
		b.GracefulRestart, b.RestartTime, b.StalePathTime = f("graceful_restart"), num(f("restart_time")), num(f("stale_path_time"))
		b.MaxPaths, b.LocalPreference = num(f("max_paths")), num(f("local_preference"))
		b.AlwaysCompareMED, b.DeterministicMED = f("always_compare_med") != "", f("deterministic_med") != ""
		b.Options = optRead(r, bgpopt.ScopeInstance, "o.", nil)
		// Redistribution has a form of its own: its settings stay.
		tabs := []string{"bestpath", "dampening", "advanced"}
		b.IPv4 = optRead(r, bgpopt.ScopeInstanceAF, "i4.", b.IPv4, tabs...)
		b.IPv6 = optRead(r, bgpopt.ScopeInstanceAF, "i6.", b.IPv6, tabs...)
	case "redistribution":
		b.Redistribute, b.RedMaps, b.RedMetrics = []string{}, map[string]string{}, map[string]uint32{}
		for _, what := range redSources {
			if f("redistribute_"+what) == "" {
				continue
			}
			b.Redistribute = append(b.Redistribute, what)
			if m := f("map_" + what); m != "" {
				b.RedMaps[what] = m
			}
			if m := f("metric_" + what); m != "" {
				n, err := strconv.ParseUint(m, 10, 32)
				if err != nil {
					p.Error = "The metric of " + what + " routes must be a number."
				}
				b.RedMetrics[what] = uint32(n)
			}
		}
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if action == "save" && p.Error == "" && s.bgpSave(tok, &p) {
		http.Redirect(w, r, bgpBack(p.VR.Name, p.Tab)+"&sub="+p.Sub+"&done=saved", http.StatusSeeOther)
		return
	}
	// Another tab, or something is wrong: the form as it was typed.
	s.render(w, http.StatusOK, "bgp.html", p)
}

// peerRead reads the fields of a neighbor or a peer profile from its form
// into what there was (which keeps the password when the box is empty).
func peerRead(r *http.Request, form *peerForm) {
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	ras, _ := strconv.ParseUint(f("remote_as"), 10, 32)
	las, _ := strconv.ParseUint(f("local_as"), 10, 32)
	if form.IsProfile {
		form.Comment = f("comment")
	} else {
		form.Address, form.Profile = f("address"), f("peer_profile")
		form.UpdateSource = f("update_source")
	}
	form.RemoteAS, form.Description = uint32(ras), f("description")
	form.Enabled, form.BFD = f("enabled") != "", f("bfd") != ""
	form.Keepalive, form.Hold, form.ConnectRetry, form.AdvertisementInterval = num(f("keepalive")), num(f("hold")), num(f("connect_retry")), num(f("advertisement_interval"))
	// A password typed replaces the one there is; the box left empty
	// keeps it, unless it is to be removed.
	if pw := r.PostFormValue("password"); pw != "" {
		form.Password = pw
	} else if f("password_remove") != "" {
		form.Password = ""
	}
	form.Multihop = num(f("multihop"))
	form.Passive, form.GracefulRestart, form.LocalAS = f("passive") != "", f("graceful_restart"), uint32(las)
	form.Options = optRead(r, bgpopt.ScopePeer, "o.", nil)
	form.BFD, form.Options = readBFD(r, form.Options)
	form.IPv4 = optRead(r, bgpopt.ScopePeerAF, "v4.", nil)
	form.IPv6 = optRead(r, bgpopt.ScopePeerAF, "v6.", nil)
}

// bgpPeerPage is the page of a neighbor.
func (s *Server) bgpPeerPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "BGP", "routing")
	if !ok {
		return
	}
	q := r.URL.Query()
	if !s.bgpOpen(tok, &p, q.Get("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	b := p.VR.BGP
	form := &peerForm{Index: -1}
	i, err := strconv.Atoi(q.Get("index"))
	switch {
	case q.Get("new") != "":
		form.New, form.Enabled = true, true
		form.Options, form.IPv4, form.IPv6 = bgpopt.Set{}, bgpopt.Set{}, bgpopt.Set{}
	case err == nil && i >= 0 && i < len(b.Neighbors):
		form.Index, form.netNeighbor = i, b.Neighbors[i]
	default:
		http.Redirect(w, r, bgpBack(p.VR.Name, "neighbors"), http.StatusSeeOther)
		return
	}
	p.Peer, p.Tab = form, peerTab(q.Get("tab"))
	s.render(w, http.StatusOK, "bgppeer.html", p)
}

func (s *Server) bgpPeerPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "BGP", "routing")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	if !s.bgpOpen(tok, &p, f("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	b := p.VR.BGP
	back := bgpBack(p.VR.Name, "neighbors")
	action, tab := r.PostFormValue("action"), peerTab(f("tab"))
	if t, ok := strings.CutPrefix(action, "tab-"); ok {
		action, tab = "show", peerTab(t)
	}
	form := &peerForm{New: f("new") == "1", Index: -1}
	if !form.New {
		var err error
		if form.Index, err = strconv.Atoi(f("index")); err != nil || form.Index < 0 || form.Index >= len(b.Neighbors) {
			http.Redirect(w, r, back, http.StatusSeeOther)
			return
		}
		form.netNeighbor = b.Neighbors[form.Index]
	}
	peerRead(r, form)
	again := func() {
		p.Peer, p.Tab = form, tab
		s.render(w, http.StatusOK, "bgppeer.html", p)
	}
	switch action {
	case "show":
		again()
		return
	case "delete":
		if !form.New {
			b.Neighbors = append(b.Neighbors[:form.Index], b.Neighbors[form.Index+1:]...)
		}
	case "save":
		if form.New {
			b.Neighbors = append(b.Neighbors, form.netNeighbor)
		} else {
			b.Neighbors[form.Index] = form.netNeighbor
		}
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if s.bgpSave(tok, &p) {
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	// Not saved: the lists as they were, the form as it was typed.
	s.bgpOpen(tok, &p, p.VR.Name)
	again()
}

// bgpEntryPage is the page of a network or an aggregate.
func (s *Server) bgpEntryPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "BGP", "routing")
	if !ok {
		return
	}
	q := r.URL.Query()
	if !s.bgpOpen(tok, &p, q.Get("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	b := p.VR.BGP
	form := &entryForm{Kind: entryKind(q.Get("kind")), Index: -1}
	i, err := strconv.Atoi(q.Get("index"))
	in := func(n int) bool { return err == nil && i >= 0 && i < n }
	switch {
	case q.Get("new") != "":
		form.New, form.Enabled, form.Options = true, true, bgpopt.Set{}
	case form.Kind == "network" && in(len(b.Networks)):
		form.Index, form.netEntry = i, b.Networks[i]
	case form.Kind == "aggregate" && in(len(b.Aggregates)):
		form.Index, form.netEntry = i, b.Aggregates[i]
	default:
		http.Redirect(w, r, bgpBack(p.VR.Name, entryTab(form.Kind)), http.StatusSeeOther)
		return
	}
	p.Entry = form
	s.render(w, http.StatusOK, "bgpentry.html", p)
}

func entryKind(k string) string {
	if k == "aggregate" {
		return k
	}
	return "network"
}

func entryTab(kind string) string {
	if kind == "aggregate" {
		return "networks&sub=aggregates"
	}
	return "networks&sub=announce"
}

func networkSub(t string) string {
	switch t {
	case "aggregates", "detail":
		return t
	}
	return "announce"
}

// bgpDetail is the routing daemon's detail-routes report of a Virtual
// Router, with the defaults filled in (D256).
type bgpDetail struct {
	apiError
	Running          bool             `json:"running"`
	DefaultLocalPref int              `json:"default_local_pref"`
	DefaultMED       int              `json:"default_med"`
	Routes           []bgpDetailRoute `json:"routes"`
}

type bgpDetailRoute struct {
	Family           string   `json:"family"`
	Prefix           string   `json:"prefix"`
	Paths            int      `json:"paths"`
	ASPath           string   `json:"as_path"`
	NextHops         []string `json:"next_hops"`
	From             string   `json:"from"`
	PeerRouterID     string   `json:"peer_router_id"`
	PeerType         string   `json:"peer_type"`
	Origin           string   `json:"origin"`
	Metric           int      `json:"metric"`
	MetricDefault    bool     `json:"metric_default"`
	LocalPref        int      `json:"local_pref"`
	LocalPrefDefault bool     `json:"local_pref_default"`
	Weight           int      `json:"weight"`
	WeightDefault    bool     `json:"weight_default"`
	Valid            bool     `json:"valid"`
	Sourced          bool     `json:"sourced"`
	Local            bool     `json:"local"`
	Best             bool     `json:"best"`
	Reason           string   `json:"reason"`
	Community        string   `json:"community"`
	LargeCommunity   string   `json:"large_community"`
	ExtCommunity     string   `json:"ext_community"`
	LastUpdate       string   `json:"last_update"`
}

// HasCommunity reports whether the route carries a community of any kind.
func (r bgpDetailRoute) HasCommunity() bool {
	return r.Community != "" || r.LargeCommunity != "" || r.ExtCommunity != ""
}

// Flags are the routing daemon's words for the path.
func (r bgpDetailRoute) Flags() string {
	var f []string
	if r.Sourced {
		f = append(f, "sourced")
	}
	if r.Local {
		f = append(f, "local")
	}
	if r.Best && r.Reason != "" {
		f = append(f, r.Reason)
	}
	return strings.Join(f, ", ")
}

// Find is what the page's filter looks through.
func (r bgpDetailRoute) Find() string {
	return strings.ToLower(strings.Join([]string{r.Prefix, r.ASPath, strings.Join(r.NextHops, " "), r.From, r.Origin, r.Community, r.LargeCommunity, r.ExtCommunity}, " "))
}

func (s *Server) bgpEntryPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "BGP", "routing")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	if !s.bgpOpen(tok, &p, f("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	b := p.VR.BGP
	form := &entryForm{Kind: entryKind(f("kind")), New: f("new") == "1", Index: -1}
	back := bgpBack(p.VR.Name, entryTab(form.Kind))
	count := map[string]int{"network": len(b.Networks), "aggregate": len(b.Aggregates)}[form.Kind]
	if !form.New {
		var err error
		if form.Index, err = strconv.Atoi(f("index")); err != nil || form.Index < 0 || form.Index >= count {
			http.Redirect(w, r, back, http.StatusSeeOther)
			return
		}
	}
	form.Prefix, form.Enabled = toCIDR(f("prefix")), f("enabled") != ""
	form.Options = optRead(r, bgpopt.Scope(form.Scope()), "o.", nil)
	i := form.Index
	switch action := r.PostFormValue("action"); {
	case action == "delete" && !form.New:
		switch form.Kind {
		case "network":
			b.Networks = append(b.Networks[:i], b.Networks[i+1:]...)
		default:
			b.Aggregates = append(b.Aggregates[:i], b.Aggregates[i+1:]...)
		}
	case action == "save":
		switch {
		case form.Kind == "network" && form.New:
			b.Networks = append(b.Networks, form.netEntry)
		case form.Kind == "network":
			b.Networks[i] = form.netEntry
		case form.Kind == "aggregate" && form.New:
			b.Aggregates = append(b.Aggregates, form.netEntry)
		default:
			b.Aggregates[i] = form.netEntry
		}
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if s.bgpSave(tok, &p) {
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	s.bgpOpen(tok, &p, p.VR.Name)
	p.Entry = form
	s.render(w, http.StatusOK, "bgpentry.html", p)
}
