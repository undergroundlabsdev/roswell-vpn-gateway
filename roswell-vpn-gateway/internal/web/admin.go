// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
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

// confirmAsk is the question before an act that occurs at once and cannot
// be undone (D391): the page shows it in place of doing the act, with what
// will occur, a box to select and the red button.
type confirmAsk struct {
	Path, Action, Title, Text, Box, Button, Back string
	// Fields are the values of the form that asked, sent again with the answer.
	Fields []confirmField
}

type confirmField struct{ Name, Value string }

// sure reports whether the admin selected the box of the question. If not,
// it puts the question on the page: the caller then shows the page and
// does nothing.
func sure(r *http.Request, p *page, ask confirmAsk) bool {
	if r.PostFormValue("sure") != "" {
		return true
	}
	if r.PostFormValue("asked") != "" {
		p.Error = "Select the box to confirm. Then select the button again."
	}
	var names []string
	for k := range r.PostForm {
		if k != "csrf" && k != "sure" && k != "asked" && k != "action" {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range r.PostForm[k] {
			ask.Fields = append(ask.Fields, confirmField{k, v})
		}
	}
	p.Confirm = &ask
	return false
}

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
	// A deletion and a revocation cannot be undone: they ask first (D391).
	if action == "delete" || action == "revoke" {
		ask := confirmAsk{Path: r.URL.Path, Back: r.URL.Path, Action: action, Title: "Delete " + name, Box: "Delete " + name, Button: "Delete",
			Text: "The gateway deletes " + name + ". If a key is with it, the gateway deletes the key too. You cannot undo this."}
		if action == "revoke" {
			ask.Title, ask.Box, ask.Button = "Revoke certificate "+name+" of "+f("ca"), "Revoke this certificate", "Revoke"
			ask.Text = "From now on, the gateway refuses a peer that shows this certificate, and closes the tunnels that use it. You cannot make a revoked certificate valid again."
		}
		if !sure(r, &p, ask) {
			if view == "cas" && action == "revoke" {
				p.ShownCA = f("ca")
			}
			s.fillPKI(tok, &p)
			s.render(w, http.StatusOK, "pki.html", p)
			return
		}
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

// mayManage reports whether a role manages the admin accounts: a
// superuser, as the API server decides (isSuper). The API server refuses
// the other roles too; this keeps them from pages that they cannot use
// (D382).
func mayManage(role string) bool { return role == "superuser" }

// sourceName names where an account is from: the gateway itself or a
// server outside it.
func sourceName(source string) string {
	switch source {
	case "":
		return "Local"
	case "ldap":
		return "LDAP"
	case "radius":
		return "RADIUS"
	case "tacacs":
		return "TACACS+"
	}
	return source
}

// SourceName names where the account is from.
func (a accountRow) SourceName() string { return sourceName(a.Source) }

// SourceName names where the account of the session is from.
func (p page) SourceName() string { return sourceName(p.Source) }

// KeyCount says how many SSH keys the account has.
func (a accountRow) KeyCount() string {
	if len(a.SSHKeys) == 1 {
		return "1 key"
	}
	return fmt.Sprintf("%d keys", len(a.SSHKeys))
}

// fillAccounts lists the accounts for a superuser.
func (s *Server) fillAccounts(tok string, p *page) {
	if !mayManage(p.Role) {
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

// noAccess answers a role that does not manage accounts, on every page and
// form of Users: the page says so and leads to Your Settings.
func (s *Server) noAccess(w http.ResponseWriter, p page) {
	p.Title, p.Section, p.NoAccess = "Users", "users", true
	s.render(w, http.StatusForbidden, "users.html", p)
}

// usersPage is System › Users (D382): the list of the accounts, Add a
// user, and Allow a name.
func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Users", "users")
	if !ok {
		return
	}
	if !mayManage(p.Role) {
		s.noAccess(w, p)
		return
	}
	if r.URL.Query().Get("done") == "deleted" {
		p.Notice = "The account is deleted."
	}
	s.fillAccounts(tok, &p)
	s.render(w, http.StatusOK, "users.html", p)
}

// userPage is the page of one account (D382), with the sub-tabs General
// and SSH Keys.
func (s *Server) userPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "User", "users")
	if !ok {
		return
	}
	if !mayManage(p.Role) {
		s.noAccess(w, p)
		return
	}
	name := r.URL.Query().Get("name")
	if name == "" {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	p.Sub = r.URL.Query().Get("sub")
	s.showUser(w, tok, p, name)
}

// showUser shows the page of the account name.
func (s *Server) showUser(w http.ResponseWriter, tok string, p page, name string) {
	p.Title, p.Section = "User "+name, "users"
	s.fillAccounts(tok, &p)
	for i := range p.Accounts {
		if p.Accounts[i].Name == name {
			p.Person = &p.Accounts[i]
		}
	}
	status := http.StatusOK
	if p.Person == nil && p.Accounts != nil {
		status = http.StatusNotFound
		if p.Error == "" {
			p.Error = "There is no account with the name " + name + "."
		}
	}
	s.render(w, status, "user.html", p)
}

// accountPost is a form that changes the account name: on the list (Add
// a user, Allow a name), on the page of the account, or on the Accounts
// page before (D382).
func (s *Server) accountPost(w http.ResponseWriter, r *http.Request, name string) {
	tok, p, ok := s.action(w, r, "Users", "users")
	if !ok {
		return
	}
	if !mayManage(p.Role) {
		s.noAccess(w, p)
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	action := f("action")
	// The deletion of an account cannot be undone: it asks first (D391).
	if action == "delete" && !sure(r, &p, confirmAsk{Path: "/users/edit?name=" + url.QueryEscape(name), Back: "/users/edit?name=" + url.QueryEscape(name), Action: "delete",
		Title: "Delete the account " + name, Box: "Delete the account " + name, Button: "Delete the account",
		Text: "The account and its SSH keys are removed. Its sessions and its open SSH sessions stop. You cannot undo this."}) {
		p.Sub = "general"
		s.showUser(w, tok, p, name)
		return
	}
	var ans apiError
	status, err := s.API.Do("POST", "/api/v1/accounts", tok, map[string]string{
		"action": action, "name": name, "role": f("role"), "password": r.PostFormValue("password"), "own_password": r.PostFormValue("own_password")}, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK && ans.Error == "password" && (action == "role" || action == "reset-mfa"):
		// Asked in a step of its own for what is a button (D363).
		p.Again = again{Action: action, Name: name, Role: f("role"), What: "Reset the second factor of " + name}
		if action == "role" {
			p.Again.What = "Give " + name + " the role " + f("role")
		}
		if r.PostForm.Has("own_password") {
			p.Error = ans.Message
		}
	case status != http.StatusOK:
		p.Error = ans.Message
	case action == "role" && name == p.User:
		// The session had the role of before, and is over.
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	case action == "delete":
		http.Redirect(w, r, "/users?done=deleted", http.StatusSeeOther)
		return
	default:
		p.Notice = map[string]string{"create": "The account is added. At the first login, the account sets up its second factor.", "password": "The password is set.",
			"role": "The role is changed. The sessions of the account were stopped.", "reset-mfa": "The second factor is reset. At the next login, the account sets up a new second factor.",
			"allow": "The gateway accepts this name now. At the first login, the admin sets up a second factor and gets the role."}[action]
	}
	if action == "create" || action == "allow" || name == "" {
		p.Title = "Users"
		s.fillAccounts(tok, &p)
		s.render(w, http.StatusOK, "users.html", p)
		return
	}
	p.Sub = "general"
	s.showUser(w, tok, p, name)
}

// keysPost adds an SSH key to the account name or takes one away (D362),
// and shows the SSH Keys of that account (D382).
func (s *Server) keysPost(w http.ResponseWriter, r *http.Request, name string) {
	tok, p, ok := s.action(w, r, "Users", "users")
	if !ok {
		return
	}
	if !mayManage(p.Role) {
		s.noAccess(w, p)
		return
	}
	p.Sub = "keys"
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	var ans apiError
	status, err := s.API.Do("POST", "/api/v1/accounts/keys", tok, map[string]string{"action": f("action"), "name": name, "key": f("key"),
		"key_name": f("key_name"), "fingerprint": f("fingerprint"), "password": r.PostFormValue("password")}, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	case f("action") == "delete":
		p.Notice = "The key is removed. The open SSH sessions of the account are stopped."
	default:
		p.Notice = "The key is added. " + name + " can log in through SSH with this key."
	}
	if p.Error != "" && f("action") != "delete" {
		p.NewKey = newKey{Account: name, Key: f("key"), Name: f("key_name")}
	}
	s.showUser(w, tok, p, name)
}

// settingsPage is Your Settings (D382), for every role: what the gateway
// knows of your account, your theme and your password.
func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Your Settings", "settings")
	if !ok {
		return
	}
	s.fillSelf(tok, &p)
	s.render(w, http.StatusOK, "settings.html", p)
}

// fillSelf finds the account of who is logged in in the list of the
// accounts, for its two-step login and SSH keys. Only a superuser can
// read the list; for another role the page has what the session says.
func (s *Server) fillSelf(tok string, p *page) {
	if !mayManage(p.Role) {
		return
	}
	var ans struct {
		Accounts []accountRow `json:"accounts"`
	}
	if status, err := s.API.Do("GET", "/api/v1/accounts", tok, nil, &ans); err != nil || status != http.StatusOK {
		return
	}
	for i := range ans.Accounts {
		if ans.Accounts[i].Name == p.User {
			p.Person = &ans.Accounts[i]
		}
	}
}

// accountsMoved answers the address of the Accounts page before (D362,
// D381): Users for who manages the accounts, else Your Settings, which
// was the part "you" of that page.
func (s *Server) accountsMoved(w http.ResponseWriter, r *http.Request) {
	_, who, ok := s.session(w, r)
	if !ok {
		return
	}
	to := "/settings"
	if mayManage(who.Role) && r.URL.Query().Get("sub") != "you" {
		to = "/users"
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) ownPassword(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Your Settings", "settings")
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
	s.fillSelf(tok, &p)
	s.render(w, http.StatusOK, "settings.html", p)
}

// themeChoice is one colour theme on Your Settings.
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
	tok, p, ok := s.action(w, r, "Your Settings", "settings")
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
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	s.fillSelf(tok, &p)
	s.render(w, http.StatusOK, "settings.html", p)
}
