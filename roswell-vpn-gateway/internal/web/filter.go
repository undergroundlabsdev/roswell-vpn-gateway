// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type connKey struct{}

// ConnContext is for http.Server: it notes when each connection began. A
// commit that changes who may reach the gateway is confirmed only over a
// connection that began after it (SPEC §7).
func ConnContext(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, time.Now())
}

// connSince returns when the request's connection began. Without the note
// (a test, a server set up without ConnContext) the answer is a time that
// no commit can be older than: such a connection confirms nothing.
func connSince(r *http.Request) time.Time {
	if t, ok := r.Context().Value(connKey{}).(time.Time); ok {
		return t
	}
	return time.Unix(1, 0)
}

type filterRule struct {
	What, Text     string
	Counted        bool
	Packets, Bytes string
	Drop           bool
}

type filterChain struct {
	Name, Title string
	Rules       []filterRule
}

type filterData struct {
	Networks, Running string // one network per line
	Changed           bool   // the candidate differs from what is in force
	Chains            []filterChain
	Message           string
	Client            string // the address this request came from
	ClientOutside     bool   // ... which the networks typed do not include
}

func (s *Server) loadFilter(tok string, p *page, r *http.Request) {
	var ans struct {
		apiError
		AdminNetworks        []string `json:"admin_networks"`
		RunningAdminNetworks []string `json:"running_admin_networks"`
		Chains               []struct {
			Name, Title string
			Rules       []struct {
				Text, What     string
				Counted        bool
				Packets, Bytes uint64
			}
		}
	}
	status, err := s.API.Do("GET", "/api/v1/filter", tok, nil, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	}
	d := &filterData{Networks: strings.Join(ans.AdminNetworks, "\n"), Running: strings.Join(ans.RunningAdminNetworks, "\n")}
	d.Changed = d.Networks != d.Running
	if status == http.StatusOK {
		d.Message = ans.Message
	}
	for _, c := range ans.Chains {
		fc := filterChain{Name: c.Name, Title: c.Title}
		if fc.Title == "" {
			fc.Title = c.Name
		}
		for _, ru := range c.Rules {
			fr := filterRule{What: ru.What, Text: ru.Text, Counted: ru.Counted, Drop: strings.HasSuffix(ru.Text, "drop")}
			if fr.What == "" {
				fr.What = ru.Text
				fr.Text = ""
			}
			if ru.Counted {
				fr.Packets, fr.Bytes = countText(ru.Packets), bytesText(ru.Bytes)
			}
			fc.Rules = append(fc.Rules, fr)
		}
		d.Chains = append(d.Chains, fc)
	}
	d.Client, d.ClientOutside = clientOutside(r, ans.AdminNetworks)
	p.Filter = d
}

// clientOutside reports the address the request came from and whether a
// list of admin networks, if not empty, leaves it out.
func clientOutside(r *http.Request, networks []string) (string, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || len(networks) == 0 {
		return host, false
	}
	addr = addr.Unmap().WithZone("")
	for _, n := range networks {
		if p, err := netip.ParsePrefix(strings.TrimSpace(n)); err == nil && p.Contains(addr) {
			return addr.String(), false
		}
	}
	return addr.String(), true
}

// countText writes a count with a space between the thousands.
func countText(n uint64) string {
	d := strconv.FormatUint(n, 10)
	var b strings.Builder
	for i, c := range d {
		if i > 0 && (len(d)-i)%3 == 0 {
			b.WriteRune('\u00a0')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// filterPage shows the rules of the packet filter that are in force: a
// page to read, with the tools of Troubleshooting (D391).
func (s *Server) filterPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Active Filter Rules", "troubleshooting")
	if !ok {
		return
	}
	p.Tab = "filter-rules"
	s.loadFilter(tok, &p, r)
	s.render(w, http.StatusOK, "filter.html", p)
}

// adminNetworksPage is the tab Admin Networks of Management (D391): who
// can reach the web interface and SSH.
func (s *Server) adminNetworksPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	p.Tab = "admin"
	s.loadSystem(tok, &p, r)
	s.loadFilter(tok, &p, r)
	s.render(w, http.StatusOK, "mgmtadmin.html", p)
}

// adminNetworksPost saves the admin networks into the candidate.
func (s *Server) adminNetworksPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	p.Tab = "admin"
	var nets []string
	for _, line := range strings.FieldsFunc(r.PostFormValue("networks"), func(c rune) bool { return c == '\n' || c == ',' || c == ' ' || c == '\r' || c == '\t' }) {
		nets = append(nets, line)
	}
	if nets == nil {
		nets = []string{}
	}
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/management", tok, map[string]any{"admin_networks": nets}, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	case len(ans.Problems) > 0:
		p.Problems = ans.Problems
	default:
		p.Notice = "The change is saved. The admin networks change when you commit. After you commit, the gateway asks you to confirm that you can still reach it."
	}
	p.Over = s.loadOverview(tok)
	p.Pending = p.Over.Pending
	s.loadSystem(tok, &p, r)
	s.loadFilter(tok, &p, r)
	s.render(w, http.StatusOK, "mgmtadmin.html", p)
}

// confirm keeps a commit on trial. It counts only over a connection made
// after the commit; when this one is older it is closed, so that the
// admin's next attempt comes over a new one.
func (s *Server) confirm(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Changes", "changes")
	if !ok {
		return
	}
	var ans configResult
	status, err := s.API.Do("POST", "/api/v1/config/confirm", tok, map[string]any{"conn_since": connSince(r).UnixNano()}, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	case !ans.OK:
		w.Header().Set("Connection", "close")
		p.Error = "The commit is not confirmed yet. Your browser used the connection that it had before the commit. That connection does not prove that you can reach the gateway. The gateway closed that connection. Click Confirm again."
	default:
		p.Notice = "The commit is confirmed. The change stays."
	}
	s.showChanges(w, tok, p)
}
