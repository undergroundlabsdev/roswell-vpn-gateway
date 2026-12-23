// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"strings"
)

// The SNMP tab of Management (D244, D245): read-only monitoring over SNMP
// version 3. The settings and the list of users are the tab; a user is a
// page.

type snmpUser struct {
	Name            string `json:"name"`
	Comment         string `json:"comment"`
	Auth            string `json:"auth"`
	Privacy         string `json:"privacy"`
	AuthPassword    string `json:"auth_password"`
	PrivacyPassword string `json:"privacy_password"`
}

// AuthText and PrivacyText name the protocols as they are known.
func (u snmpUser) AuthText() string {
	return map[string]string{"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}[u.Auth]
}
func (u snmpUser) PrivacyText() string {
	return map[string]string{"aes128": "AES-128", "aes256": "AES-256"}[u.Privacy]
}

type snmpData struct {
	apiError
	Enabled  bool       `json:"enabled"`
	Contact  string     `json:"contact"`
	Location string     `json:"location"`
	Managers []string   `json:"managers"`
	Users    []snmpUser `json:"users"`
	// Open are the management interfaces that are open to SNMP.
	Open []string
}

// snmpUserForm is a user on its page.
type snmpUserForm struct {
	New bool
	snmpUser
}

const snmpPath = "/management/snmp"

// redacted is what stands for a passphrase that is set and not shown.
const redacted = "********"

func (s *Server) snmpLoad(tok string, p *page) *snmpData {
	d := &snmpData{}
	if status, err := s.API.Do("GET", "/api/v1/snmp", tok, nil, d); err != nil || status != http.StatusOK {
		p.Error = "The SNMP settings could not be read."
	}
	return d
}

func (s *Server) snmpPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.SNMP = s.snmpLoad(tok, &p)
	s.snmpTab(tok, &p, r)
	s.render(w, http.StatusOK, "snmp.html", p)
}

func (s *Server) snmpPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	d := &snmpData{Enabled: f("enabled") != "", Contact: f("contact"), Location: f("location"), Managers: []string{}}
	for _, m := range r.PostForm["managers"] {
		if m = strings.TrimSpace(m); m != "" {
			d.Managers = append(d.Managers, m)
		}
	}
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/snmp", tok, map[string]any{"enabled": d.Enabled, "contact": d.Contact, "location": d.Location, "managers": d.Managers}, &ans)
	if p.result(status, err, ans) {
		http.Redirect(w, r, snmpPath+"?done=saved", http.StatusSeeOther)
		return
	}
	// What was typed stays; the users are read again.
	d.Users = s.snmpLoad(tok, &page{}).Users
	p.SNMP = d
	s.snmpTab(tok, &p, r)
	s.render(w, http.StatusOK, "snmp.html", p)
}

func (s *Server) snmpUserPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "SNMP User", "mgmt-network")
	if !ok {
		return
	}
	d := s.snmpLoad(tok, &p)
	form := &snmpUserForm{}
	if r.URL.Query().Get("new") != "" {
		form.New, form.Auth, form.Privacy = true, "sha256", "aes128"
	} else {
		for _, u := range d.Users {
			if u.Name == r.URL.Query().Get("name") {
				form.snmpUser = u
			}
		}
		if form.Name == "" {
			http.Redirect(w, r, snmpPath, http.StatusSeeOther)
			return
		}
	}
	p.SNMPUser = form
	s.render(w, http.StatusOK, "snmpuser.html", p)
}

func (s *Server) snmpUserPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "SNMP User", "mgmt-network")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	form := &snmpUserForm{New: f("new") == "1"}
	form.Name, form.Comment, form.Auth, form.Privacy = f("name"), f("comment"), f("auth"), f("privacy")
	// A passphrase is sent on as typed. Left empty on a user that exists,
	// it stays as it is: the placeholder says so to the gateway.
	form.AuthPassword, form.PrivacyPassword = r.PostFormValue("auth_password"), r.PostFormValue("privacy_password")
	d := s.snmpLoad(tok, &page{})
	exists := false
	for _, u := range d.Users {
		exists = exists || u.Name == form.Name
	}
	again := func() {
		// Nothing typed as a passphrase is shown again.
		form.AuthPassword, form.PrivacyPassword = "", ""
		p.SNMPUser = form
		s.render(w, http.StatusOK, "snmpuser.html", p)
	}
	api := "/api/v1/snmp/users/" + url.PathEscape(form.Name)
	var ans configResult
	var status int
	var err error
	switch r.PostFormValue("action") {
	case "delete":
		status, err = s.API.Do("DELETE", api, tok, nil, &ans)
	case "save":
		switch {
		case form.Name == "":
			p.Error = "Give the user a name."
		case form.New && exists:
			p.Error = "There is an SNMP user of that name already."
		case form.New && (form.AuthPassword == "" || form.PrivacyPassword == ""):
			p.Error = "A new user must have an authentication passphrase and a privacy passphrase."
		}
		if p.Error != "" {
			again()
			return
		}
		send := form.snmpUser
		if !form.New {
			if send.AuthPassword == "" {
				send.AuthPassword = redacted
			}
			if send.PrivacyPassword == "" {
				send.PrivacyPassword = redacted
			}
		}
		status, err = s.API.Do("PUT", api, tok, send, &ans)
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if p.result(status, err, ans) {
		http.Redirect(w, r, snmpPath+"?done=saved", http.StatusSeeOther)
		return
	}
	again()
}

// snmpTab makes the page the SNMP tab of Management (D245), as the
// Cluster tab is made: the other tabs show their counts, so the
// management settings are read too. What SNMP has to say stays.
func (s *Server) snmpTab(tok string, p *page, r *http.Request) {
	said, problems, notice := p.Error, p.Problems, p.Notice
	p.Tab = "snmp"
	s.loadSystem(tok, p, r)
	if said != "" || len(problems) > 0 {
		p.Error, p.Problems = said, problems
	}
	if notice != "" {
		p.Notice = notice
	}
}
