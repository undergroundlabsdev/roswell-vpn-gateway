// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strings"
	"time"
)

type pkiItem struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Subject  string `json:"subject"`
	NotAfter string `json:"not_after"`
	KeyType  string `json:"key_type"` // "ECDSA P-384", "ML-DSA-87" (D345)
	// Web: the web interfaces it serves; WebWarning: a CA on ECDSA P-256
	// above it (D346).
	Web        []string `json:"web"`
	WebWarning string   `json:"web_warning"`
	Names      []string `json:"names"`
	Issued     int      `json:"issued"`
	CRLUntil   string   `json:"crl_until"`
	Own        bool     `json:"own"` // the trusted copy of a CA of the gateway's
	// Certs: what a CA of this gateway issued (D323).
	Certs []issuedItem `json:"certs"`
}

type issuedItem struct {
	Serial   string `json:"serial"`
	Name     string `json:"name"`
	Subject  string `json:"subject"`
	NotAfter string `json:"not_after"`
	Signed   bool   `json:"signed"`
	Revoked  bool   `json:"revoked"`
}

// pkiShow asks for one certificate as text: an object by its name, or,
// with ca, one that CA signed from a request, by its serial (D323).
func (s *Server) pkiShow(tok, name, ca string, p *page) string {
	var ans struct {
		apiError
		PEM string `json:"pem"`
	}
	status, err := s.API.Do("POST", "/api/v1/pki", tok, map[string]any{"action": "show", "name": name, "ca": ca}, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	}
	return ans.PEM
}

type accountRow struct {
	Name string `json:"name"`
	Role string `json:"role"`
	MFA  bool   `json:"mfa"`
	// From where logins to it are refused now (D361).
	Refused []struct {
		Address string    `json:"address"`
		Until   time.Time `json:"until"`
	} `json:"refused"`
	HeldUntil *time.Time `json:"held_until"`
	Source    string     `json:"source"` // "" the gateway's own, "ldap" a directory's
	// NoPassword: nobody has set one yet, so nobody can log in (D362).
	NoPassword bool `json:"no_password"`
	// SSH: it may log in over SSH, with one of these keys (D362).
	SSH     bool `json:"ssh"`
	SSHKeys []struct {
		Name        string    `json:"name"`
		Kind        string    `json:"kind"`
		Fingerprint string    `json:"fingerprint"`
		Added       time.Time `json:"added"`
	} `json:"ssh_keys"`
}

// again is a change of an account that waits for the password of who asked
// for it (D363); What says it in words.
type again struct{ Action, Name, Role, What string }

// newKey is the form that adds an SSH key, as it was sent.
type newKey struct{ Account, Key, Name string }

func (s *Server) fillPKI(tok string, p *page) {
	var ans struct {
		apiError
		Items []pkiItem `json:"items"`
	}
	status, err := s.API.Do("GET", "/api/v1/pki", tok, nil, &ans)
	switch {
	case err != nil:
		p.Error = "The certificates could not be read."
	case status != http.StatusOK:
		p.Error = ans.Message
	default:
		p.PKI = ans.Items
	}
}

func (s *Server) pkiPage(w http.ResponseWriter, r *http.Request) {
	view, title, section := pkiView(r)
	tok, p, ok := s.authed(w, r, title, section)
	if !ok {
		return
	}
	p.PKIView, p.PKIPath = view, r.URL.Path
	// A name clicked in the list shows that certificate as text. It holds
	// no secret: a key is never part of what is shown. A CA shown lists
	// what it issued; a serial of it shows one it signed (D323).
	q := r.URL.Query()
	if name := strings.TrimSpace(q.Get("show")); name != "" {
		if serial := strings.TrimSpace(q.Get("serial")); serial != "" && view == "cas" {
			if pem := s.pkiShow(tok, serial, name, &p); pem != "" {
				p.PEM, p.PEMName, p.PEMKeep = pem, name+", certificate "+serial, true
			}
		} else if pem := s.pkiShow(tok, name, "", &p); pem != "" {
			p.PEM, p.PEMName = pem, name
		}
		if view == "cas" {
			p.ShownCA = name
		}
	}
	s.fillPKI(tok, &p)
	s.render(w, http.StatusOK, "pki.html", p)
}

func (s *Server) pkiPost(w http.ResponseWriter, r *http.Request) {
	view, title, section := pkiView(r)
	tok, p, ok := s.action(w, r, title, section)
	if !ok {
		return
	}
	p.PKIView, p.PKIPath = view, r.URL.Path
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	action := f("action")
	if action == "import" {
		action = f("kind")
	}
	kind := ""
	if action == "delete" {
		kind = map[string]string{"cas": "ca", "trusted": "trusted"}[view]
		if kind == "" {
			kind = "cert"
		}
	}
	name := f("name")
	if action == "revoke" {
		name = f("serial")
	}
	body := map[string]any{"action": action, "kind": kind, "name": name, "ca": f("ca"), "cn": f("cn"),
		"sans": lines(r.PostFormValue("sans")), "pem": r.PostFormValue("pem"), "key_pem": r.PostFormValue("key_pem")}
	// The key's type, where a CA or a certificate is made (D345).
	if kt := f("key_type"); kt != "" && (action == "ca-create" || action == "issue") {
		body["key_type"] = kt
	}
	var ans struct {
		apiError
		PEM    string   `json:"pem"`
		Report []string `json:"report"`
	}
	status, err := s.API.Do("POST", "/api/v1/pki", tok, body, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	case action == "show":
		p.PEM, p.PEMName = ans.PEM, f("name")
	case action == "sign":
		// The certificate, and the CA's beside it: both go to the peer's
		// administrator (D323).
		p.PEM, p.PEMName, p.PEMKeep = ans.PEM, "Signed: "+name, true
		p.CAPEM = s.pkiShow(tok, f("ca"), "", &p)
		p.ShownCA = f("ca")
	case action == "revoke":
		p.Notice = "Certificate " + name + " is revoked. From now on, the gateway refuses a peer that shows this certificate."
		p.ShownCA = f("ca")
	default:
		p.Notice = map[string]string{"ca-create": "The CA is created.", "issue": "The certificate is issued.", "delete": f("name") + " was deleted."}[action]
		if p.Notice == "" {
			p.Notice = "The import is complete."
		}
	}
	// The tunnels a revocation closed.
	p.Closed = ans.Report
	s.fillPKI(tok, &p)
	s.render(w, http.StatusOK, "pki.html", p)
}

// fillAccounts lists the accounts for a superuser; for anyone else the
// page has only the form for their own password.
func (s *Server) fillAccounts(tok string, p *page) {
	if p.Role != "superuser" {
		return
	}
	var ans struct {
		apiError
		Accounts []accountRow `json:"accounts"`
		Roles    []string     `json:"roles"`
		Problem  string       `json:"ssh_problem"`
	}
	status, err := s.API.Do("GET", "/api/v1/accounts", tok, nil, &ans)
	switch {
	case err != nil:
		p.Error = "The accounts could not be read."
	case status != http.StatusOK:
		p.Error = ans.Message
	default:
		p.Accounts, p.Roles, p.SSHProblem = ans.Accounts, ans.Roles, ans.Problem
	}
}

func (s *Server) accountsPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Accounts", "accounts")
	if !ok {
		return
	}
	s.fillAccounts(tok, &p)
	s.render(w, http.StatusOK, "accounts.html", p)
}

func (s *Server) accountsPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Accounts", "accounts")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	var ans apiError
	status, err := s.API.Do("POST", "/api/v1/accounts", tok, map[string]string{
		"action": f("action"), "name": f("name"), "role": f("role"), "password": r.PostFormValue("password"), "own_password": r.PostFormValue("own_password")}, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK && ans.Error == "password" && (f("action") == "role" || f("action") == "reset-mfa"):
		// Asked in a step of its own for what is a button in the list.
		p.Again = again{Action: f("action"), Name: f("name"), Role: f("role"), What: "Reset the second factor of " + f("name")}
		if f("action") == "role" {
			p.Again.What = "Give " + f("name") + " the role " + f("role")
		}
		if r.PostForm.Has("own_password") {
			p.Error = ans.Message
		}
	case status != http.StatusOK:
		p.Error = ans.Message
	case f("action") == "role" && f("name") == p.User:
		// The session had the role of before, and is over.
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	default:
		p.Notice = map[string]string{"create": "The account is added. At the first login, the account sets up its second factor.", "password": "The password is set.",
			"role": "The role is changed. The sessions of the account were stopped.", "reset-mfa": "The second factor is reset. At the next login, the account sets up a new second factor.",
			"delete": "The account is deleted.", "allow": "The gateway accepts this name now. At the first login, the admin sets up a second factor and gets the role."}[f("action")]
	}
	s.fillAccounts(tok, &p)
	s.render(w, http.StatusOK, "accounts.html", p)
}

// keysPost adds an SSH key to an account or takes one away (D362).
func (s *Server) keysPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Accounts", "accounts")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	var ans apiError
	status, err := s.API.Do("POST", "/api/v1/accounts/keys", tok, map[string]string{"action": f("action"), "name": f("name"), "key": f("key"),
		"key_name": f("key_name"), "fingerprint": f("fingerprint"), "password": r.PostFormValue("password")}, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	case f("action") == "delete":
		p.Notice = "The key is removed. The open SSH sessions of the account are stopped."
	default:
		p.Notice = "The key is added. " + f("name") + " can log in through SSH with this key."
	}
	if p.Error != "" && f("action") != "delete" {
		p.NewKey = newKey{Account: f("name"), Key: f("key"), Name: f("key_name")}
	}
	s.fillAccounts(tok, &p)
	s.render(w, http.StatusOK, "accounts.html", p)
}

func (s *Server) ownPassword(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Accounts", "accounts")
	if !ok {
		return
	}
	if r.PostFormValue("new") != r.PostFormValue("again") {
		p.Error = "The two entries of the new password are not the same."
	} else {
		var ans apiError
		status, err := s.API.Do("POST", "/api/v1/password", tok, map[string]string{"old": r.PostFormValue("old"), "new": r.PostFormValue("new")}, &ans)
		switch {
		case err != nil:
			p.Error = "The gateway did not answer."
		case status != http.StatusOK:
			p.Error = ans.Message
		default:
			p.Notice = "Your password is changed."
		}
	}
	s.fillAccounts(tok, &p)
	s.render(w, http.StatusOK, "accounts.html", p)
}

// themeChoice is one colour theme on the Accounts page.
type themeChoice struct{ Key, Name, Note string }

// Themes are the colour themes an admin can choose (D219).
func (p page) Themes() []themeChoice {
	return []themeChoice{
		{"", "Automatic", "Light or dark, the same as the setting of your computer"},
		{"roswell", "Roswell", "Navy menu, blue and amber"},
		{"daybreak", "Daybreak", "Warm: orange and blue"},
		{"forest", "Forest", "Green and amber"},
		{"graphite", "Graphite", "Almost no color"},
		{"dusk", "Dusk", "Dark"},
	}
}

// ownTheme stores the colour theme of the admin who is logged in.
func (s *Server) ownTheme(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Accounts", "accounts")
	if !ok {
		return
	}
	var ans apiError
	theme := r.PostFormValue("theme")
	status, err := s.API.Do("PUT", "/api/v1/session/theme", tok, map[string]string{"theme": theme}, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	default:
		http.Redirect(w, r, "/accounts", http.StatusSeeOther)
		return
	}
	s.fillAccounts(tok, &p)
	s.render(w, http.StatusOK, "accounts.html", p)
}
