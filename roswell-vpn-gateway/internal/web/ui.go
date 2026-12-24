// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// overview is what every page behind the login shows: the gateway's name,
// whether changes wait to be committed, and how far the first set-up is.
type overview struct {
	Pending bool
	// CandidateRevision is the candidate's, for the forms (D363).
	CandidateRevision int `json:"candidate_revision"`
	// Mismatch: the configuration belongs to another gateway (SPEC §8.8).
	Mismatch                               bool `json:"mismatch"`
	Labels, Outside, Inside, Tunnels, VPNs int
	Committed                              bool
	Hostname, Version                      string
	// Warnings are what to know before committing the candidate (D205).
	Warnings []string `json:"warnings"`
	// Updates: the operating system's updates that wait (D287).
	Updates *updatesInfo `json:"updates"`
	// A commit on trial (the admin networks changed): the time left to
	// confirm it and the time of day at which it is undone.
	ConfirmSeconds int    `json:"confirm_seconds"`
	ConfirmUntil   string `json:"confirm_until"`
	// In a cluster: its gateways, this one first, and the one whose
	// values this session edits.
	Members []member `json:"members"`
	Editing string   `json:"editing"`
	// Watch: what the watchdog did in the last day, and what it left to an
	// admin (D315).
	Watch *watchReport `json:"watch"`
	// Expiry: what expires within 30 days or has expired (D317).
	Expiry []expiry `json:"expiry"`
	// Backup: the last scheduled backup, when backups are on (D320).
	Backup *backupLast `json:"backup"`
}

// expiry is a certificate, CA or CRL that expires soon or has expired.
type expiry struct {
	Kind    string    `json:"kind"`
	Name    string    `json:"name"`
	Member  string    `json:"member"`
	At      time.Time `json:"at"`
	Expired bool      `json:"expired"`
}

// Text says it in a sentence, without the date: "Certificate cp-gw1
// expires in 10 days", "The web certificate of roswell-gw2 is expired".
func (e expiry) Text() string {
	what := "The " + e.Kind
	if e.Name != "" {
		what = strings.ToUpper(e.Kind[:1]) + e.Kind[1:] + " " + e.Name
	}
	if e.Member != "" {
		what += " of " + e.Member
	}
	if e.Expired {
		return what + " is expired"
	}
	switch days := int(time.Until(e.At).Hours() / 24); days {
	case 0:
		return what + " expires today"
	case 1:
		return what + " expires tomorrow"
	default:
		return fmt.Sprintf("%s expires in %d days", what, days)
	}
}

// watchReport is the watchdog's report as the API gives it.
type watchReport struct {
	Running bool `json:"running"`
	Events  []struct {
		At             time.Time `json:"at"`
		What, Did, Why string
	} `json:"events"`
	Problems []struct {
		What, Text string
		Since      time.Time `json:"since"`
	} `json:"problems"`
}

// member is a gateway of the cluster.
type member struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
	Own  bool   `json:"own"`
}

// Other returns the other member when this session edits that one's
// values, and nil when it edits those of the gateway it is on.
func (o overview) Other() *member {
	for i := range o.Members {
		if m := &o.Members[i]; m.UUID == o.Editing && !m.Own {
			return m
		}
	}
	return nil
}

// OwnName is the name of the gateway the session is on, in a cluster.
func (o overview) OwnName() string {
	for _, m := range o.Members {
		if m.Own {
			return m.Name
		}
	}
	return o.Hostname
}

// gateway chooses whose values this session edits, and returns to the
// page the choice was made on.
func (s *Server) gateway(w http.ResponseWriter, r *http.Request) {
	tok, _, ok := s.action(w, r, "Gateway", "")
	if !ok {
		return
	}
	var ans apiError
	_, _ = s.API.Do("POST", "/api/v1/session/gateway", tok, map[string]string{"uuid": r.PostFormValue("gateway")}, &ans)
	// Only a page of this site: a path, never another host.
	back := r.PostFormValue("back")
	if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") || strings.ContainsAny(back, "\\\r\n\t") {
		back = "/status"
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// ConfirmLeft says how long is left to confirm, in words.
func (o overview) ConfirmLeft() string {
	// Rounded to the nearest minute: "5 minutes" straight after the commit.
	if m := (o.ConfirmSeconds + 30) / 60; m >= 2 {
		return fmt.Sprintf("%d minutes", m)
	}
	if o.ConfirmSeconds >= 60 {
		return "1 minute"
	}
	return fmt.Sprintf("%d seconds", o.ConfirmSeconds)
}

type tiles struct {
	VPNUp, VPNTotal, LinkUp, Ports, BGPUp, BGPTotal, OSPFUp, OSPFTotal int
	// The health of a tile, shown at its edge (D378): ok, warn, bad or none.
	VPNClass, BGPClass, OSPFClass string
}

// tunnelRow is one VPN Connection on the overview.
type tunnelRow struct {
	Name, State, Class, Peer, Since, In, Out, Detail string
	// How many parts are up, and the mark of a line that needs action (D378).
	Parts, PartsUp int
	Attn           string
	// Of the VPN Connection's configuration, to be found by (D204).
	Comment string
	Tags    []string
}

type tunnelJSON struct {
	Name            string `json:"name"`
	State           string `json:"state"`
	Outside         string `json:"outside"`
	TunnelInterface string `json:"tunnel_interface"`
	Peer            string `json:"peer"`
	LocalID         string `json:"local_id"`
	PeerID          string `json:"peer_id"`
	IKE             string `json:"ike"`
	Since           string `json:"since"`
	BytesIn         uint64 `json:"bytes_in"`
	BytesOut        uint64 `json:"bytes_out"`
	Parts           int    `json:"parts"`
	PartsUp         int    `json:"parts_up"`
	Detail          string `json:"detail"`
}

// In and Out are the traffic counters as text.
func (t tunnelJSON) In() string  { return bytesText(t.BytesIn) }
func (t tunnelJSON) Out() string { return bytesText(t.BytesOut) }

// Class is the colour of the state.
func (t tunnelJSON) Class() string { return stateClass(t.State) }

type bgpJSON struct {
	VirtualRouter string `json:"virtual_router"`
	Address       string `json:"address"`
	Description   string `json:"description"`
	RemoteAS      uint32 `json:"remote_as"`
	State         string `json:"state"`
	Detail        string `json:"detail"`
	Since         string `json:"since"`
	Received      int    `json:"received"`
	Sent          int    `json:"sent"`
	BFD           bool   `json:"bfd"`
}

type ospfJSON struct {
	VirtualRouter string `json:"virtual_router"`
	Interface     string `json:"interface"`
	Family        string `json:"family"`
	Neighbor      string `json:"neighbor"`
	State         string `json:"state"`
	Detail        string `json:"detail"`
	Since         string `json:"since"`
	Class         string `json:"-"`
}

// bgpRow is one BGP neighbor on the overview.
type bgpRow struct {
	bgpJSON
	Class string
}

type diffLine struct{ Class, Mark, Text string }

// stateClass is the colour of a state: a word alone must never be the only
// sign, so the word is always shown beside it.
func stateClass(state string) string {
	switch state {
	case "up":
		return "up"
	case "p1": // phase 1 alone: the word in green, the dot in yellow
		return "p1"
	case "connecting", "waiting":
		return "connecting"
	case "down":
		return "down"
	}
	return "disabled"
}

// bytesText writes a byte count the way people read it.
func bytesText(n uint64) string {
	switch {
	case n == 0:
		return "0"
	case n < 1<<10:
		return fmt.Sprintf("%d B", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	case n < 1<<30:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
}

// where says in plain words which routing instance a port is in.
func where(instance string) string {
	switch {
	case instance == "default":
		return "management network"
	case instance == "VR-HOLD":
		return "unused"
	case strings.HasPrefix(instance, "VR-OUT-"):
		return "outside (" + instance + ")"
	case instance == "" || instance == "?":
		return "unknown"
	}
	return "in " + instance
}

func (s *Server) loadOverview(tok string) overview {
	var o overview
	_, _ = s.API.Do("GET", "/api/v1/overview", tok, nil, &o)
	return o
}

// liveStatus asks for the tunnels and ports as they are now.
func (s *Server) liveStatus(tok string, p *page) (tunnels []tunnelJSON, ports []port) {
	var ans struct {
		apiError
		Tunnels  []tunnelJSON `json:"tunnels"`
		PortList []port       `json:"port_list"`
		BGP      []bgpJSON    `json:"bgp"`
		OSPF     []ospfJSON   `json:"ospf"`
		BFD      []bfdJSON    `json:"bfd"`
		// Set when the status is the other member's (D173).
		Remote  bool   `json:"remote"`
		Gateway string `json:"gateway"`
		Age     int    `json:"age"`
	}
	status, err := s.API.Do("GET", "/api/v1/status", tok, nil, &ans)
	if ans.Remote {
		p.StatusOf, p.StatusAge = ans.Gateway, ans.Age
	}
	switch {
	case err != nil:
		p.Error = "The status could not be read."
	case status != http.StatusOK:
		p.Error = ans.Message
	}
	for i := range ans.PortList {
		ans.PortList[i].Where = where(ans.PortList[i].Instance)
	}
	for _, b := range ans.BFD {
		b.Class = stateClass(b.State)
		p.BFD = append(p.BFD, b)
	}
	for _, n := range ans.OSPF {
		n.Class = stateClass(n.State)
		p.OSPF = append(p.OSPF, n)
		p.Tiles.OSPFTotal++
		if n.State == "up" {
			p.Tiles.OSPFUp++
		}
	}
	for _, n := range ans.BGP {
		p.BGP = append(p.BGP, bgpRow{n, stateClass(n.State)})
		if n.State != "disabled" {
			p.Tiles.BGPTotal++
		}
		if n.State == "up" {
			p.Tiles.BGPUp++
		}
	}
	return ans.Tunnels, ans.PortList
}

// labelChoices are the labels a port may be given: as many Outside and
// Inside numbers as the gateway has ports.
func labelChoices(ports int) []string {
	if ports < 2 {
		ports = 2
	}
	if ports > 16 {
		ports = 16
	}
	var out []string
	for i := 1; i <= ports; i++ {
		out = append(out, fmt.Sprintf("OUT-%04d", i))
	}
	for i := 1; i <= ports; i++ {
		out = append(out, fmt.Sprintf("IN-%04d", i))
	}
	return out
}

// diff compares two texts line by line and returns the changed lines with
// a little of what surrounds them.
func diff(before, after string) []diffLine {
	a, b := strings.Split(strings.TrimRight(before, "\n"), "\n"), strings.Split(strings.TrimRight(after, "\n"), "\n")
	// Longest common subsequence, the plain way: configurations are small.
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var all []diffLine
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			all = append(all, diffLine{"ctx", " ", a[i]})
			i, j = i+1, j+1
		// What was removed is shown before what took its place.
		case i < len(a) && (j == len(b) || lcs[i+1][j] >= lcs[i][j+1]):
			all = append(all, diffLine{"del", "-", a[i]})
			i++
		default:
			all = append(all, diffLine{"add", "+", b[j]})
			j++
		}
	}
	// Unchanged lines far from any change are left out.
	const around = 3
	keep := make([]bool, len(all))
	for k, l := range all {
		if l.Class != "ctx" {
			for m := k - around; m <= k+around; m++ {
				if m >= 0 && m < len(all) {
					keep[m] = true
				}
			}
		}
	}
	var out []diffLine
	gap := false
	for k, l := range all {
		if keep[k] {
			if gap && len(out) > 0 {
				out = append(out, diffLine{"ctx", " ", "…"})
			}
			out, gap = append(out, l), false
		} else {
			gap = true
		}
	}
	return out
}

func (s *Server) configText(tok, which string) string {
	var ans struct{ Text string }
	_, _ = s.API.Do("GET", "/api/v1/config/"+which, tok, nil, &ans)
	return ans.Text
}

// changes shows what is waiting to be committed.
func (s *Server) changes(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Changes", "changes")
	if !ok {
		return
	}
	s.showChanges(w, tok, p)
}

func (s *Server) showChanges(w http.ResponseWriter, tok string, p page) {
	p.Over = s.loadOverview(tok)
	p.Pending = p.Over.Pending
	p.Seen = p.Over.CandidateRevision
	if p.Pending {
		p.Diff = diff(s.configText(tok, "running"), s.configText(tok, "candidate"))
	}
	s.render(w, http.StatusOK, "changes.html", p)
}

func (s *Server) discard(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Changes", "changes")
	if !ok {
		return
	}
	var ans configResult
	status, err := s.API.Do("POST", "/api/v1/config/discard", tok, map[string]string{}, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	default:
		p.Notice = "The changes were discarded. The pages show the running configuration again."
	}
	s.showChanges(w, tok, p)
}

// updatesInfo is what the operating system says is waiting to be installed.
type updatesInfo struct {
	Checked  int64    `json:"checked"`
	Total    int      `json:"total"`
	Security int      `json:"security"`
	Packages []string `json:"packages"`
	Reboot   bool     `json:"reboot"`
	Problem  string   `json:"problem"`
}

// Text says it in a sentence, "" when there is nothing to say.
func (u *updatesInfo) Text() string {
	if u == nil || u.Total == 0 {
		return ""
	}
	n := func(i int, what string) string {
		if i == 1 {
			return "1 " + what
		}
		return strconv.Itoa(i) + " " + what + "s"
	}
	s := n(u.Total, "update") + " of the operating system "
	if u.Total == 1 {
		s += "is available"
	} else {
		s += "are available"
	}
	switch {
	case u.Security == u.Total && u.Total == 1:
		s += ", a security update"
	case u.Security == u.Total:
		s += ", all security updates"
	case u.Security > 0:
		s += ", " + n(u.Security, "security update") + " among them"
	}
	return s + "."
}

// Stale reports whether the package lists could not be refreshed for a
// week, or never: nothing is then known about what is waiting.
func (u *updatesInfo) Stale(now time.Time) bool {
	return u != nil && u.Problem != "" && (u.Checked == 0 || now.Sub(time.Unix(u.Checked, 0)) > 7*24*time.Hour)
}

// First are the first packages by name, the security ones first.
func (u *updatesInfo) First() string {
	if u == nil {
		return ""
	}
	p := u.Packages
	more := ""
	if len(p) > 8 {
		more, p = " and "+strconv.Itoa(len(p)-8)+" more", p[:8]
	}
	return strings.Join(p, ", ") + more
}
