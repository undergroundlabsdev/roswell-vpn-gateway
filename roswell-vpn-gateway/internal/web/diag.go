// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Troubleshooting (D261): a tab per tool. The tools run on the gateway
// the admin is logged in to.

type diagIface struct {
	Label    string `json:"label"`
	Device   string `json:"device"`
	Instance string `json:"instance"`
}

type diagNeighbor struct {
	Address  string `json:"address"`
	IPv6     bool   `json:"ipv6"`
	MAC      string `json:"mac"`
	State    string `json:"state"`
	Device   string `json:"device"`
	Label    string `json:"label"`
	Instance string `json:"instance"`
}

// Find is what the filter box of the table looks in.
func (n diagNeighbor) Find() string {
	return strings.ToLower(strings.Join([]string{n.Address, n.MAC, n.State, n.Device, n.Label, n.Instance}, " "))
}

// Bad: the neighbor did not answer.
func (n diagNeighbor) Bad() bool {
	return strings.Contains(n.State, "failed") || strings.Contains(n.State, "incomplete")
}

type diagCounter struct {
	Device    string `json:"device"`
	Label     string `json:"label"`
	Instance  string `json:"instance"`
	State     string `json:"state"`
	MTU       int    `json:"mtu"`
	RxPackets uint64 `json:"rx_packets"`
	RxBytes   uint64 `json:"rx_bytes"`
	RxErrors  uint64 `json:"rx_errors"`
	RxDropped uint64 `json:"rx_dropped"`
	TxPackets uint64 `json:"tx_packets"`
	TxBytes   uint64 `json:"tx_bytes"`
	TxErrors  uint64 `json:"tx_errors"`
	TxDropped uint64 `json:"tx_dropped"`
}

func (c diagCounter) Find() string {
	return strings.ToLower(c.Label + " " + c.Device + " " + c.Instance + " " + c.State)
}

// StateClass colours the kernel's operating state.
func (c diagCounter) StateClass() string {
	switch c.State {
	case "UP":
		return "up"
	case "DOWN", "LOWERLAYERDOWN":
		return "down"
	}
	return "disabled"
}

type diagRoute struct {
	Instance    string `json:"instance"`
	Destination string `json:"destination"`
	Type        string `json:"type"`
	Gateway     string `json:"gateway"`
	Device      string `json:"device"`
	Label       string `json:"label"`
	Source      string `json:"source"`
}

type diagCapture struct {
	Interface string `json:"interface"`
	Device    string `json:"device"`
	Filter    string `json:"filter"`
	When      string `json:"when"`
	Bytes     int    `json:"bytes"`
	Said      string `json:"said"`
	Text      string `json:"text"`
	More      bool   `json:"more"`
}

// WhenText is the time of the capture as the pages write times.
func (c diagCapture) WhenText() string {
	if t, err := time.Parse(time.RFC3339, c.When); err == nil {
		return t.Format("2006-01-02 15:04:05")
	}
	return c.When
}

type diagResult struct {
	Command    string         `json:"command"`
	Resolved   string         `json:"resolved"`
	Output     string         `json:"output"`
	Instances  []string       `json:"instances"`
	Interfaces []diagIface    `json:"interfaces"`
	VPNs       []string       `json:"vpns"`
	Neighbors  []diagNeighbor `json:"neighbors"`
	Counters   []diagCounter  `json:"counters"`
	Route      *diagRoute     `json:"route"`
	Capture    *diagCapture   `json:"capture"`
}

type diagAnswer struct {
	apiError
	Result diagResult `json:"result"`
	File   []byte     `json:"file"`
}

// diagData is the Troubleshooting page.
type diagData struct {
	// CanAct: the role may send and record packets (operator and above).
	CanAct     bool
	Gateway    string
	Instances  []string
	Interfaces []diagIface
	VPNs       []string
	// What the form holds.
	Instance, Target, Source string
	Count, Size              string
	NoFragment, ICMP         bool
	Interface, Filter        string
	Packets, Seconds         string
	VPN, Lines, Contains     string
	All                      bool
	// Ran: a tool was run and Result is its answer.
	Ran    bool
	Result diagResult
	// Limits, for the hints.
	MaxCount, MaxSize, MaxPackets, MaxSeconds, MaxLines, Snap, Shown int
}

// ARP and NDP split the neighbor table by family.
func (d *diagData) ARP() []diagNeighbor { return d.family(false) }
func (d *diagData) NDP() []diagNeighbor { return d.family(true) }
func (d *diagData) family(v6 bool) []diagNeighbor {
	var out []diagNeighbor
	for _, n := range d.Result.Neighbors {
		if n.IPv6 == v6 {
			out = append(out, n)
		}
	}
	return out
}

var diagTabs = []string{"ping", "traceroute", "arp", "route", "counters", "capture"}

func canOperate(role string) bool { return canWrite(role) || role == "operator" }

func (s *Server) diagCall(tok, tool string, body map[string]any, p *page) (diagAnswer, bool) {
	var ans diagAnswer
	if body == nil {
		body = map[string]any{}
	}
	status, err := s.API.Do("POST", "/api/v1/troubleshooting/"+tool, tok, body, &ans)
	switch {
	case err != nil:
		if p.Error == "" {
			p.Error = "The gateway did not answer."
		}
		return ans, false
	case status != http.StatusOK:
		if p.Error == "" {
			p.Error = ans.Message
		}
		return ans, false
	}
	return ans, true
}

func (s *Server) diagLoad(tok string, p *page) *diagData {
	d := &diagData{CanAct: canOperate(p.Role), Gateway: diagGateway(p), Count: "5", Size: "56", Packets: "100", Seconds: "10", Lines: "200",
		MaxCount: 20, MaxSize: 65507, MaxPackets: 1000, MaxSeconds: 60, MaxLines: 2000, Snap: 2048, Shown: 200}
	if ans, ok := s.diagCall(tok, "choices", nil, p); ok {
		d.Instances, d.Interfaces, d.VPNs = ans.Result.Instances, ans.Result.Interfaces, ans.Result.VPNs
	}
	return d
}

// diagNumber reads a number of a form; "" is the tool's own default.
func diagNumber(p *page, v, what string) int {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		if p.Error == "" {
			p.Error = what + " must be a number that is 1 or more."
		}
		return -1
	}
	return n
}

func diagTab(t string) string {
	if has(diagTabs, t) {
		return t
	}
	return ""
}

func (s *Server) diagPage(w http.ResponseWriter, r *http.Request) {
	// The IKE log has one form, on Monitoring, Logs (D390): the address
	// of its form of before leads there, with what was asked for.
	if r.PathValue("tab") == "ike-log" {
		q, keep := r.URL.Query(), url.Values{}
		for _, k := range []string{"vpn", "contains", "lines"} {
			if v := strings.TrimSpace(q.Get(k)); v != "" {
				keep.Set(k, v)
			}
		}
		to := "/logs/ike"
		if len(keep) > 0 {
			to += "?" + keep.Encode()
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	tab := diagTab(r.PathValue("tab"))
	if tab == "" {
		http.Redirect(w, r, "/troubleshooting/ping", http.StatusSeeOther)
		return
	}
	tok, p, ok := s.authed(w, r, "Troubleshooting", "troubleshooting")
	if !ok {
		return
	}
	p.Tab = tab
	d := s.diagLoad(tok, &p)
	p.Diag = d
	q := r.URL.Query()
	get := func(k string) string { return strings.TrimSpace(q.Get(k)) }
	switch tab {
	case "arp":
		if ans, ok := s.diagCall(tok, "neighbors", nil, &p); ok {
			d.Ran, d.Result = true, ans.Result
		}
	case "counters":
		if ans, ok := s.diagCall(tok, "counters", nil, &p); ok {
			d.Ran, d.Result = true, ans.Result
		}
	case "route":
		d.Instance, d.Target, d.Source = get("instance"), get("target"), get("source")
		if d.Target != "" {
			if ans, ok := s.diagCall(tok, "route", map[string]any{"instance": d.Instance, "target": d.Target, "source": d.Source}, &p); ok {
				d.Ran, d.Result = true, ans.Result
			}
		}
	case "capture":
		if q.Get("done") == "deleted" {
			p.Notice = "The packet capture was deleted."
		}
		if d.CanAct {
			if ans, ok := s.diagCall(tok, "capture-last", nil, &p); ok {
				d.Result = ans.Result
			}
		}
	}
	s.render(w, http.StatusOK, "troubleshooting.html", p)
}

func (s *Server) diagPost(w http.ResponseWriter, r *http.Request) {
	tab := diagTab(r.PathValue("tab"))
	if tab != "ping" && tab != "traceroute" && tab != "capture" {
		http.Redirect(w, r, "/troubleshooting/ping", http.StatusSeeOther)
		return
	}
	tok, p, ok := s.action(w, r, "Troubleshooting", "troubleshooting")
	if !ok {
		return
	}
	p.Tab = tab
	d := s.diagLoad(tok, &p)
	p.Diag = d
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	if !d.CanAct {
		p.Error = "Your role cannot run this tool."
		s.render(w, http.StatusForbidden, "troubleshooting.html", p)
		return
	}
	switch tab {
	case "ping":
		d.Instance, d.Target, d.Source, d.Count, d.Size, d.NoFragment = f("instance"), f("target"), f("source"), f("count"), f("size"), f("no_fragment") != ""
		count, size := diagNumber(&p, d.Count, "The count"), diagNumber(&p, d.Size, "The size")
		if p.Error == "" {
			if ans, ok := s.diagCall(tok, "ping", map[string]any{"instance": d.Instance, "target": d.Target, "source": d.Source, "count": count, "size": size, "no_fragment": d.NoFragment}, &p); ok {
				d.Ran, d.Result = true, ans.Result
			}
		}
	case "traceroute":
		d.Instance, d.Target, d.Source, d.ICMP = f("instance"), f("target"), f("source"), f("probe") == "icmp"
		if ans, ok := s.diagCall(tok, "traceroute", map[string]any{"instance": d.Instance, "target": d.Target, "source": d.Source, "icmp": d.ICMP}, &p); ok {
			d.Ran, d.Result = true, ans.Result
		}
	case "capture":
		if r.PostFormValue("action") == "delete" {
			if _, ok := s.diagCall(tok, "capture-delete", nil, &p); ok {
				http.Redirect(w, r, "/troubleshooting/capture?done=deleted", http.StatusSeeOther)
				return
			}
			break
		}
		d.Interface, d.Filter, d.Packets, d.Seconds = f("interface"), f("filter"), f("packets"), f("seconds")
		packets, seconds := diagNumber(&p, d.Packets, "The number of packets"), diagNumber(&p, d.Seconds, "The time")
		if p.Error == "" {
			if ans, ok := s.diagCall(tok, "capture", map[string]any{"interface": d.Interface, "filter": d.Filter, "packets": packets, "seconds": seconds}, &p); ok {
				d.Ran, d.Result = true, ans.Result
			}
		}
		// A capture that failed leaves the one of before to be seen.
		if !d.Ran {
			said := p.Error
			if ans, ok := s.diagCall(tok, "capture-last", nil, &p); ok {
				d.Result = ans.Result
			}
			p.Error = said
		}
	}
	s.render(w, http.StatusOK, "troubleshooting.html", p)
}

// diagCaptureFile hands the capture file to the browser.
func (s *Server) diagCaptureFile(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Troubleshooting", "troubleshooting")
	if !ok {
		return
	}
	ans, ok := s.diagCall(tok, "capture-file", nil, &p)
	if !ok || ans.Result.Capture == nil {
		http.Redirect(w, r, "/troubleshooting/capture", http.StatusSeeOther)
		return
	}
	c := ans.Result.Capture
	stamp := s.Now().UTC().Format("20060102-150405")
	if t, err := time.Parse(time.RFC3339, c.When); err == nil {
		stamp = t.Format("20060102-150405")
	}
	name := fmt.Sprintf("%s-%s-%s.pcap", diagGateway(&p), c.Interface, stamp)
	name = strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' {
			return c
		}
		return '-'
	}, name)
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(ans.File)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(ans.File)
}

// diagGateway names the gateway the tools run on: the one chosen with
// Gateway at the top of the page (D264).
func diagGateway(p *page) string {
	if m := p.Over.Other(); m != nil {
		return m.Name
	}
	return p.Over.OwnName()
}
