// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strings"
	"time"
)

type clusterMember struct {
	UUID      string   `json:"uuid"`
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

// clusterData is this gateway's part in a cluster, for the Cluster page.
type clusterData struct {
	apiError
	Mode        string         `json:"mode"`
	Peer        *clusterMember `json:"peer"`
	JoinAddress string         `json:"join_address"`
	Until       int64          `json:"until"`
	LastError   string         `json:"last_error"`
	Rehome      bool           `json:"rehome"`
	Me          clusterMember  `json:"me"`
	Fingerprint string         `json:"fingerprint"`
	PeerOK      bool           `json:"peer_ok"`
	PeerSeen    int64          `json:"peer_seen"`
	PeerRelease string         `json:"peer_release"`
	PeerDetail  string         `json:"peer_detail"`
	// The configuration: the revisions, and what the last visit did.
	Revision     int    `json:"revision"`
	PeerRevision int    `json:"peer_revision"`
	SyncAction   string `json:"sync_action"`
	SyncResult   string `json:"sync_result"`
	// The PKI, in the same terms.
	PKIRevision     int    `json:"pki_revision"`
	PeerPKIRevision int    `json:"peer_pki_revision"`
	PKIAction       string `json:"pki_action"`
	PKIResult       string `json:"pki_result"`
	// And the admin accounts.
	AccountsKnown        bool   `json:"accounts_known"`
	AccountsRevision     int    `json:"accounts_revision"`
	PeerAccountsRevision int    `json:"peer_accounts_revision"`
	AccountsAction       string `json:"accounts_action"`
	AccountsResult       string `json:"accounts_result"`

	// For the page.
	SyncRefused bool   // the other member would not take what was sent
	PKIRefused  bool   // the same for the PKI
	AccRefused  bool   // and for the accounts
	OtherChoice bool   // the configuration or the certificates are in conflict too
	UntilText   string // when an open join ends, as a time of day
	SeenAgo     string // how long ago the other member was asked
	Beating     bool   // the other member answered within heartbeatFresh
	Release     string // the software version this gateway runs
	Address     string // what was typed into the join form
	Typed       string // the fingerprint typed into the join form
}

func (s *Server) loadCluster(tok string, p *page) *clusterData {
	d := &clusterData{Release: s.Release}
	status, err := s.API.Do("GET", "/api/v1/cluster", tok, nil, d)
	switch {
	case err != nil:
		p.Error = "The state of the cluster could not be read."
	case status != http.StatusOK:
		p.Error = d.Message
	}
	if d.Until > 0 {
		d.UntilText = time.Unix(d.Until, 0).Format("15:04")
	}
	d.SyncRefused = d.SyncAction == "push" && !strings.HasPrefix(d.SyncResult, "applied")
	d.PKIRefused = d.PKIAction == "push" && !strings.HasPrefix(d.PKIResult, "taken")
	d.AccRefused = d.AccountsAction == "push" && !strings.HasPrefix(d.AccountsResult, "taken")
	d.OtherChoice = d.SyncAction == "conflict" || d.PKIAction == "conflict"
	if d.PeerSeen > 0 {
		since := time.Since(time.Unix(d.PeerSeen, 0))
		d.SeenAgo = ago(since)
		d.Beating = d.PeerOK && since <= heartbeatFresh
	}
	return d
}

// heartbeatFresh is how old the other member's last answer may be for the
// heartbeat to count as healthy. The members ask each other every five
// seconds, so this is three asks.
const heartbeatFresh = 15 * time.Second

// ago writes a short time the way a person would.
func ago(d time.Duration) string {
	switch {
	case d < 2*time.Second:
		return "just now"
	case d < time.Minute:
		return d.Round(time.Second).String() + " ago"
	}
	return d.Round(time.Minute).String() + " ago"
}

// clusterTab makes the page the Cluster tab of Management (D180): the tabs
// show how many management interfaces and routes there are, so the
// management settings are read too. What the cluster part has to say stays.
func (s *Server) clusterTab(tok string, p *page, r *http.Request) {
	said := p.Error
	p.Tab = "cluster"
	s.loadSystem(tok, p, r)
	if said != "" {
		p.Error = said
	}
}

func (s *Server) clusterPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	p.Cluster = s.loadCluster(tok, &p)
	p.Notice = map[string]string{
		"establish": "This gateway now waits for the new member.",
		"left":      "This gateway is not in a cluster now.",
		"mine":      "The data of this gateway stays. This gateway sends it to the other member now.",
		"theirs":    "The data of the other member stays. In a few seconds, it replaces the data of this gateway.",
		"rehome":    "The change is complete. If the other member has the same change, the members find each other again in a few seconds.",
	}[r.URL.Query().Get("done")]
	s.clusterTab(tok, &p, r)
	s.render(w, http.StatusOK, "cluster.html", p)
}

func (s *Server) clusterPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	action, keep := r.PostFormValue("action"), ""
	if k, ok := strings.CutPrefix(action, "keep-"); ok {
		action, keep = "resolve", k
	}
	address := strings.TrimSpace(r.PostFormValue("address"))
	// The two actions of "vgw rehome" (SPEC §8.6): with the other member's
	// new address, or without one.
	switch action {
	case "rehome-open":
		action, address = "rehome", ""
	case "rehome":
		if address == "" {
			p.Error = "Type the new address of the other member, or select Accept from the Management Network."
			p.Cluster = s.loadCluster(tok, &p)
			s.clusterTab(tok, &p, r)
			s.render(w, http.StatusOK, "cluster.html", p)
			return
		}
	}
	// To leave the cluster, and to keep the data of one member where the
	// two differ, cannot be undone: they ask first (D391).
	if action == "leave" || action == "resolve" {
		ask := confirmAsk{Path: "/cluster", Back: "/cluster", Action: r.PostFormValue("action"), Title: "Leave the cluster", Box: "Leave the cluster", Button: "Leave the cluster",
			Text: "This gateway forgets the other member and gets a new cluster CA. Thus it does not trust anything that the other member has. To make a cluster again, you must establish it again. You cannot undo this."}
		if action == "resolve" {
			ask.Title, ask.Box, ask.Button = "Keep the data of this gateway", "Replace the data of the other member", "Keep this gateway's data"
			ask.Text = "The data of this gateway replaces the data of the other member, where the two are different."
			if keep == "theirs" {
				ask.Title, ask.Box, ask.Button = "Keep the data of the other member", "Replace the data of this gateway", "Keep the other member's data"
				ask.Text = "The data of the other member replaces the data of this gateway, where the two are different."
			}
			ask.Text += " A configuration that is replaced stays as an earlier revision. Certificates and accounts that are replaced do not stay."
		}
		if !sure(r, &p, ask) {
			p.Cluster = s.loadCluster(tok, &p)
			s.clusterTab(tok, &p, r)
			s.render(w, http.StatusOK, "cluster.html", p)
			return
		}
	}
	// The password is sent on as typed: spaces in it count.
	var ans apiError
	status, err := s.API.Do("POST", "/api/v1/cluster", tok, map[string]string{
		"action": action, "password": r.PostFormValue("password"), "address": address,
		"fingerprint": strings.TrimSpace(r.PostFormValue("fingerprint")), "keep": keep}, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	default:
		// A join runs on by itself; the page then shows how it went.
		done := map[string]string{"establish": "?done=establish", "leave": "?done=left", "resolve": "?done=" + keep, "rehome": "?done=rehome"}[action]
		http.Redirect(w, r, "/cluster"+done, http.StatusSeeOther)
		return
	}
	p.Cluster = s.loadCluster(tok, &p)
	p.Cluster.Address = address
	p.Cluster.Typed = strings.TrimSpace(r.PostFormValue("fingerprint"))
	s.clusterTab(tok, &p, r)
	s.render(w, http.StatusOK, "cluster.html", p)
}
