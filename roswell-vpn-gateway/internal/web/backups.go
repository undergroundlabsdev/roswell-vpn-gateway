// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// System › Backups (D320): an encrypted gateway bundle of each gateway,
// uploaded by SFTP, daily or weekly.

type backupsSettings struct {
	Enabled    bool   `json:"enabled"`
	Server     string `json:"server"`
	Port       int    `json:"port,omitempty"`
	User       string `json:"user"`
	Directory  string `json:"directory"`
	HostKey    string `json:"host_key"`
	Schedule   string `json:"schedule"`
	Weekday    string `json:"weekday,omitempty"`
	Time       string `json:"time"`
	Passphrase string `json:"passphrase"`
	// Password of the account, typed again: sent, never shown (D361).
	Password string `json:"password,omitempty"`
}

type backupLast struct {
	Attempt time.Time `json:"attempt"`
	Success time.Time `json:"success"`
	File    string    `json:"file"`
	Error   string    `json:"error"`
}

type hostKey struct {
	Line        string `json:"line"`
	Fingerprint string `json:"fingerprint"`
}

type backupsData struct {
	Backups   backupsSettings `json:"backups"`
	Running   bool            `json:"running"`
	Weekdays  []string        `json:"weekdays"`
	PublicKey string          `json:"public_key"`
	Last      *backupLast     `json:"last"`
	Other     string          `json:"other"`
	OtherKey  string          `json:"other_key"`
	// HostKeys: the server's keys, just read.
	HostKeys []hostKey
}

// Kind is the key's algorithm, as its line begins.
func (k hostKey) Kind() string { kind, _, _ := strings.Cut(k.Line, " "); return kind }

// Pinned is the fingerprint of the pinned key, if it is one of those read.
func (d *backupsData) Pinned(line string) bool { return line != "" && line == d.Backups.HostKey }

func (s *Server) backupsLoad(tok string, p *page) *backupsData {
	d := &backupsData{}
	if status, err := s.API.Do("GET", "/api/v1/backups", tok, nil, d); err != nil || status != http.StatusOK {
		p.Error = "The backup settings could not be read."
	}
	return d
}

func (s *Server) backupsPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Backups", "backups")
	if !ok {
		return
	}
	// The part of the page that is open (D381); the template checks it.
	p.Sub = r.URL.Query().Get("sub")
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration. It takes effect when you commit."
	}
	p.Backups = s.backupsLoad(tok, &p)
	s.render(w, http.StatusOK, "backups.html", p)
}

func (s *Server) backupsPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Backups", "backups")
	if !ok {
		return
	}
	p.Sub = r.URL.Query().Get("sub")
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	in := backupsSettings{Enabled: f("enabled") != "", Server: f("server"), User: f("user"), Directory: f("directory"), HostKey: f("host_key"),
		Schedule: f("schedule"), Weekday: f("weekday"), Time: f("time"), Passphrase: r.PostFormValue("passphrase"), Password: r.PostFormValue("password")}
	if in.Schedule != "weekly" {
		in.Weekday = ""
	}
	if v := f("port"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			p.Error = "The port must be a number from 1 to 65535."
		}
		in.Port = n
	}
	d := s.backupsLoad(tok, &p)
	save := func() bool {
		var ans configResult
		status, err := s.API.Do("PUT", "/api/v1/backups", tok, in, &ans)
		return p.result(status, err, ans)
	}
	act := func(action string, body any) (map[string]any, bool) {
		ans := map[string]any{}
		status, err := s.API.Do("POST", "/api/v1/backups/"+action, tok, body, &ans)
		switch {
		case err != nil:
			p.Error = "The gateway did not answer."
		case status != http.StatusOK:
			p.Error, _ = ans["message"].(string)
		case ans["ok"] != true:
			p.Error, _ = ans["message"].(string)
		default:
			return ans, true
		}
		return ans, false
	}
	do := f("do")
	if f("pin") != "" {
		do = "pin"
	}
	if p.Error == "" {
		switch do {
		case "save":
			if save() {
				http.Redirect(w, r, withSub("/system/backups?done=saved", r), http.StatusSeeOther)
				return
			}
		case "pin":
			in.HostKey = f("pin")
			if save() {
				http.Redirect(w, r, withSub("/system/backups?done=saved", r), http.StatusSeeOther)
				return
			}
		case "scan":
			port := in.Port
			if port == 0 {
				port = 22
			}
			var ans struct {
				OK       bool      `json:"ok"`
				Message  string    `json:"message"`
				HostKeys []hostKey `json:"host_keys"`
			}
			status, err := s.API.Do("POST", "/api/v1/backups/scan", tok, map[string]any{"server": in.Server, "port": port}, &ans)
			switch {
			case err != nil:
				p.Error = "The gateway did not answer."
			case status != http.StatusOK || !ans.OK:
				p.Error = ans.Message
			default:
				d.HostKeys = ans.HostKeys
				p.Notice = "Compare the fingerprint with the fingerprint on the server (ssh-keygen -lf on its key). Then pin the key with the same fingerprint."
			}
		case "test":
			if ans, ok := act("test", map[string]any{}); ok {
				p.Notice, _ = ans["message"].(string)
			}
		case "run":
			if _, ok := act("run", map[string]any{"password": in.Password}); ok {
				p.Notice = "The backup was made and uploaded."
				d = s.backupsLoad(tok, &p)
			}
		}
	}
	// A passphrase typed but not saved is not sent back in the page: the
	// field shows the placeholder only when one is stored, and is empty
	// otherwise, so that no placeholder is ever saved as the passphrase.
	stored := d.Backups.Passphrase
	d.Backups = in
	d.Backups.Passphrase, d.Backups.Password = "", ""
	if stored != "" {
		d.Backups.Passphrase = stored
	}
	p.Backups = d
	s.render(w, http.StatusOK, "backups.html", p)
}
