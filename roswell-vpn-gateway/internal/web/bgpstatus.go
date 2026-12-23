// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// BGP as it runs (D226): the peers and the BGP table of a Virtual Router,
// and one peer with its session and the routes exchanged with it. These
// pages show what is in force; nothing on them changes the configuration.

type bgpStatus struct {
	apiError
	VirtualRouter string          `json:"virtual_router"`
	Running       bool            `json:"running"`
	LocalAS       uint32          `json:"local_as"`
	RouterID      string          `json:"router_id"`
	Peers         []bgpStatusPeer `json:"peers"`
	Routes        []bgpTableRoute `json:"routes"`
	RoutesMore    int             `json:"routes_more"`
	Peer          *bgpPeerDetail  `json:"peer"`
	PeerRoutes    *bgpRoutes      `json:"peer_routes"`

	// Made for the page of one peer.
	// Accepted is the routing daemon's "routes", All its "received-routes".
	Accepted, All []bgpRoute
}

type bgpStatusPeer struct {
	Address     string `json:"address"`
	Description string `json:"description"`
	Profile     string `json:"profile"`
	RemoteAS    uint32 `json:"remote_as"`
	State       string `json:"state"`
	Detail      string `json:"detail"`
	Since       string `json:"since"`
	Received    int    `json:"received"`
	Sent        int    `json:"sent"`
	MsgReceived int    `json:"msg_received"`
	MsgSent     int    `json:"msg_sent"`
	BFD         bool   `json:"bfd"`
}

func (p bgpStatusPeer) Class() string { return stateClass(p.State) }
func (p bgpStatusPeer) Up() bool      { return p.State == "up" }

type bgpTableRoute struct {
	Family    string `json:"family"`
	Prefix    string `json:"prefix"`
	NextHop   string `json:"next_hop"`
	From      string `json:"from"`
	ASPath    string `json:"as_path"`
	Origin    string `json:"origin"`
	LocalPref int    `json:"local_pref"`
	Metric    int    `json:"metric"`
	Weight    int    `json:"weight"`
	Valid     bool   `json:"valid"`
	Best      bool   `json:"best"`
	Multipath bool   `json:"multipath"`
	Reason    string `json:"reason"`
	First     bool   // the first path of its network in the list
}

func (r bgpTableRoute) HasLocalPref() bool { return r.LocalPref >= 0 }
func (r bgpTableRoute) HasMetric() bool    { return r.Metric >= 0 }

type bgpPeerDetail struct {
	Address        string   `json:"address"`
	Found          bool     `json:"found"`
	State          string   `json:"state"`
	Detail         string   `json:"detail"`
	Since          string   `json:"since"`
	RemoteAS       uint32   `json:"remote_as"`
	LocalAS        uint32   `json:"local_as"`
	External       bool     `json:"external"`
	RemoteRouterID string   `json:"remote_router_id"`
	Hostname       string   `json:"hostname"`
	Profile        string   `json:"profile"`
	LocalAddress   string   `json:"local_address"`
	RemoteAddress  string   `json:"remote_address"`
	HoldTime       int      `json:"hold_time"`
	Keepalive      int      `json:"keepalive"`
	Established    int      `json:"established"`
	Dropped        int      `json:"dropped"`
	LastReset      string   `json:"last_reset"`
	LastResetAgo   string   `json:"last_reset_ago"`
	BFD            string   `json:"bfd"`
	GRLocal        string   `json:"gr_local"`
	GRRemote       string   `json:"gr_remote"`
	Capabilities   []string `json:"capabilities"`
	Messages       []struct {
		Kind     string `json:"kind"`
		Sent     int    `json:"sent"`
		Received int    `json:"received"`
	} `json:"messages"`
	Families []struct {
		Family   string `json:"family"`
		Accepted int    `json:"accepted"`
		Sent     int    `json:"sent"`
	} `json:"families"`
	PrefixStats []struct {
		What string `json:"what"`
		N    int    `json:"n"`
	} `json:"prefix_stats"`
}

func (p bgpPeerDetail) Class() string { return stateClass(p.State) }

// Of returns the paths of one address family, the first of each network
// marked.
func (b *bgpStatus) Of(family string) []bgpTableRoute {
	var out []bgpTableRoute
	for _, r := range b.Routes {
		if r.Family == family {
			r.First = len(out) == 0 || out[len(out)-1].Prefix != r.Prefix
			out = append(out, r)
		}
	}
	return out
}

// Networks counts the networks of one address family.
func (b *bgpStatus) Networks(family string) int {
	n := 0
	for _, r := range b.Of(family) {
		if r.First {
			n++
		}
	}
	return n
}

// Up counts the peers with a session.
func (b *bgpStatus) Up() int {
	n := 0
	for _, p := range b.Peers {
		if p.Up() {
			n++
		}
	}
	return n
}

func bgpStatusTab(tab string, peer bool) string {
	if peer {
		switch tab {
		case "routes", "advertised", "received", "filtered":
			return tab
		}
		return "summary"
	}
	switch tab {
	case "ipv4", "ipv6":
		return tab
	}
	return "peers"
}

// bgpStatusPage is BGP of one Virtual Router as it runs, or one of its
// peers (?neighbor=).
func (s *Server) bgpStatusPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "BGP status", "routing")
	if !ok {
		return
	}
	q := r.URL.Query()
	if !s.bgpOpen(tok, &p, q.Get("vr")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	nb := strings.TrimSpace(q.Get("neighbor"))
	p.Tab = bgpStatusTab(q.Get("tab"), nb != "")
	path := "/api/v1/bgp-status?vr=" + url.QueryEscape(p.VR.Name)
	if nb != "" {
		path += "&neighbor=" + url.QueryEscape(nb)
	}
	b := &bgpStatus{}
	status, err := s.API.Do("GET", path, tok, nil, b)
	switch {
	case err != nil:
		p.Error = "The state of BGP could not be read."
	case status == http.StatusForbidden:
		p.Error = "Your role does not let you see the routing tables."
	case status != http.StatusOK && nb != "":
		p.Error = nb + " is not an active neighbor yet. Commit first."
	case status != http.StatusOK:
		p.Error = "The state of BGP could not be read."
	default:
		if pr := b.PeerRoutes; pr != nil {
			for _, rt := range pr.Received {
				if rt.Accepted {
					b.Accepted = append(b.Accepted, rt)
				} else {
					b.All = append(b.All, rt)
				}
			}
		}
		p.BGPStatus = b
	}
	if p.BGPStatus == nil {
		p.BGPStatus = &bgpStatus{VirtualRouter: p.VR.Name}
		nb = ""
		p.Tab = "peers"
	}
	p.BGPPeer = nb
	p.BGPAsk = nb != "" && q.Get("ask") == "reset" && p.CanWrite
	if note := map[string]string{"in": "The gateway asked " + nb + " to send its routes again.", "out": "The gateway sent its routes to " + nb + " again.", "session": "The session with " + nb + " was reset. The session starts again automatically."}[q.Get("done")]; note != "" && nb != "" {
		p.Notice = note
	}
	s.render(w, http.StatusOK, "bgpstatus.html", p)
}

// Find is what the filter box of a table looks through, in lower case.
func (r bgpTableRoute) Find() string {
	return strings.ToLower(strings.Join([]string{r.Prefix, r.NextHop, r.From, r.ASPath, r.Origin}, " "))
}
func (r bgpRoute) Find() string {
	return strings.ToLower(strings.Join([]string{r.Prefix, r.NextHop, r.ASPath}, " "))
}
func (p bgpStatusPeer) Find() string {
	return strings.ToLower(strings.Join([]string{p.Address, p.Description, p.Profile, p.State, p.Detail, fmt.Sprint(p.RemoteAS)}, " "))
}

// bgpStatusPost acts on the session with one neighbor, at once (D228):
// its routes asked for again, ours sent again, or the session reset.
func (s *Server) bgpStatusPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "BGP status", "routing")
	if !ok {
		return
	}
	vr, nb, what := strings.TrimSpace(r.PostFormValue("vr")), strings.TrimSpace(r.PostFormValue("neighbor")), r.PostFormValue("action")
	back := "/routing/bgp/status?vr=" + url.QueryEscape(vr) + "&neighbor=" + url.QueryEscape(nb)
	if what != "in" && what != "out" && what != "session" {
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	var ans apiError
	status, err := s.API.Do("POST", "/api/v1/bgp-clear", tok, map[string]string{"vr": vr, "neighbor": nb, "what": what}, &ans)
	if err == nil && status == http.StatusOK {
		http.Redirect(w, r, back+"&done="+what, http.StatusSeeOther)
		return
	}
	// Said on the page of the peer, which is read again.
	if !s.bgpOpen(tok, &p, vr) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
		return
	}
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status == http.StatusForbidden:
		p.Error = "Your role does not let you do this."
	default:
		p.Error = "The action was not done: " + ans.Message + "."
	}
	b := &bgpStatus{}
	if st, e2 := s.API.Do("GET", "/api/v1/bgp-status?vr="+url.QueryEscape(p.VR.Name)+"&neighbor="+url.QueryEscape(nb), tok, nil, b); e2 != nil || st != http.StatusOK {
		http.Redirect(w, r, "/routing/bgp/status?vr="+url.QueryEscape(vr), http.StatusSeeOther)
		return
	}
	p.BGPStatus, p.BGPPeer, p.Tab = b, nb, "summary"
	s.render(w, http.StatusOK, "bgpstatus.html", p)
}
