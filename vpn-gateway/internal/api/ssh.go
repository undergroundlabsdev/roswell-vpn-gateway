// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"

	"roswell-vpn-gateway/internal/accounts"
)

// SSH with the gateway's accounts (D321). sshd and sudo ask a PAM module
// of the product's own, which asks here through vgw-auth, as root. The
// login is the browser's, step by step, through the same handlers: the
// gateway's accounts and the directories, the locks and the limits, the
// password and then the code. Only superusers get in (D322); the
// session the steps made is dropped at the end, as nothing else uses it.

// sshAllowed: the roles that may log in over SSH, to a shell with sudo.
// A shell with sudo is root, so superusers alone (D322): an admin as root
// would reach what the web keeps from admins (the backups, the keys, the
// account store, the audit record).
func sshAllowed(role string) bool {
	return role == accounts.RoleSuperuser
}

// sshAnswer is what vgw-auth is told: ok (with the role), code (with the
// ticket to give it with), or no (with why, for the audit record and the
// person at the terminal).
type sshAnswer struct {
	Result  string `json:"result"`
	Role    string `json:"role,omitempty"`
	Ticket  string `json:"ticket,omitempty"`
	Message string `json:"message,omitempty"`
}

// inner runs one of the login handlers as if the web server asked it, so
// that the limits per source address apply to the SSH client's.
// For sudo, which has no remote address, it asks as root: each account's
// own lock holds, and no lock of one source shared by all the admins.
func (s *Server) inner(h http.HandlerFunc, path, token string, body any, uid uint32) (int, loginReply) {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	r = r.WithContext(WithPeer(r.Context(), uid))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h(w, r)
	var out loginReply
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// drop ends a session the steps made, without a line of its own.
func (s *Server) drop(token string) {
	s.mu.Lock()
	if sess, ok := s.sessions[token]; ok {
		delete(s.sessions, token)
		s.ended(sess)
	}
	s.mu.Unlock()
}

func (s *Server) sshLogin(w http.ResponseWriter, r *http.Request) {
	if uid, _ := peer(r); uid != 0 {
		fail(w, http.StatusForbidden, "forbidden", "only root on the gateway may do this")
		return
	}
	var in struct{ Step, Service, Name, Password, From, Ticket, Code string }
	if !read(w, r, &in) {
		return
	}
	service := "ssh"
	if in.Service == "sudo" || in.Service == "sudo-i" {
		service = "sudo"
	}
	from := fromAddr(in.From)
	if in.From == "" {
		from = "the gateway"
	}
	no := func(who, msg string) {
		audit(who, from, "%s refused: %s", service, msg)
		reply(w, http.StatusOK, sshAnswer{Result: "no", Message: msg})
	}
	done := func(who, role, token string) {
		s.drop(token)
		if role == "" {
			// A directory's admin the gateway has not met: it learns of
			// them at a login in the web interface (D321).
			no(who, "log in to the web interface once first")
			return
		}
		if !sshAllowed(role) {
			no(who, "the role "+role+" may not log in over SSH")
			return
		}
		audit(who, from, "%s: accepted, role %s", service, role)
		reply(w, http.StatusOK, sshAnswer{Result: "ok", Role: role})
	}
	switch in.Step {
	case "password":
		// A name the gateway has no account for is not the gateway's:
		// the system's own passwords decide (a Debian user of the machine).
		// A directory's admin has an account here from a first login in
		// the web interface on.
		if _, err := s.Accounts.Get(strings.ToLower(strings.TrimSpace(in.Name))); err != nil {
			reply(w, http.StatusOK, sshAnswer{Result: "skip"})
			return
		}
		// sudo has no remote host: the limits of the gateway itself.
		at := in.From
		if at == "" {
			at = "127.0.0.1"
		}
		uid := s.WebUID
		if service == "sudo" {
			uid = 0
		}
		code, out := s.inner(s.login, "/api/v1/login", "", map[string]string{"name": in.Name, "password": in.Password, "from": at}, uid)
		if code != http.StatusOK {
			reply(w, http.StatusOK, sshAnswer{Result: "no", Message: loginFailed})
			return
		}
		if service == "sudo" && out.Next != "" {
			// sudo asks the password alone: it was right, and the
			// account's role decides, whatever the login still wanted.
			role := ""
			if a, err := s.Accounts.Get(in.Name); err == nil {
				role = a.Role
			}
			done(in.Name, role, out.Token)
			return
		}
		switch out.Next {
		case "":
			done(in.Name, out.Role, out.Token)
		case "code":
			role := ""
			if a, err := s.Accounts.Get(in.Name); err == nil {
				role = a.Role
			}
			// A role that may not log in over SSH is told so before its
			// code is asked.
			if !sshAllowed(role) {
				done(in.Name, role, out.Token)
				return
			}
			reply(w, http.StatusOK, sshAnswer{Result: "code", Ticket: out.Token})
		case "enrol":
			s.drop(out.Token)
			no(in.Name, "set up the second factor in the web interface first")
		case "password":
			s.drop(out.Token)
			no(in.Name, "choose a new password in the web interface first")
		default:
			s.drop(out.Token)
			no(in.Name, "this login cannot be finished over SSH")
		}
	case "code":
		code, out := s.inner(s.loginCode, "/api/v1/login/code", in.Ticket, map[string]string{"code": in.Code}, s.WebUID)
		if code != http.StatusOK {
			s.drop(in.Ticket)
			reply(w, http.StatusOK, sshAnswer{Result: "no", Message: loginFailed})
			return
		}
		done(out.Name, out.Role, out.Token)
	default:
		fail(w, http.StatusBadRequest, "bad_request", "the step is password or code")
	}
}
