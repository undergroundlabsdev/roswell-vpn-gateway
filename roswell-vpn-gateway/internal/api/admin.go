// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/pki"
)

// Uploaded PEM text is limited in size and looked at here, in the
// unprivileged API server, before anything is passed to vgwd (SPEC §9).
const maxPEM = 256 << 10

func isSuper(role string) bool { return role == accounts.RoleSuperuser }

// endSessions ends every session of an account.
func (s *Server) endSessions(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.sessions {
		if v.name == name {
			delete(s.sessions, k)
			s.ended(v)
		}
	}
}

// endOthers ends every session of an account but the one a request came
// with.
func (s *Server) endOthers(r *http.Request, sess *session) {
	_, tok := s.find(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.sessions {
		if v.name == sess.name && k != tok {
			delete(s.sessions, k)
			s.ended(v)
		}
	}
}

// ---- the PKI for VPN Connections ----

func (s *Server) pkiGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	resp := s.ask(w, control.Request{Op: control.OpPKI, Sub: control.PKIList})
	if resp == nil {
		return
	}
	items := resp.PKI
	if items == nil {
		items = []control.PKIItem{}
	}
	reply(w, http.StatusOK, map[string]any{"items": items})
}

// pkiPost carries out one PKI action.
func (s *Server) pkiPost(w http.ResponseWriter, r *http.Request, sess *session) {
	var req struct {
		Action string   `json:"action"`
		Name   string   `json:"name"`
		Kind   string   `json:"kind"` // delete: ca, cert, peer or trusted
		CA     string   `json:"ca"`
		CN     string   `json:"cn"`
		SANs   []string `json:"sans"`
		PEM    string   `json:"pem"`
		KeyPEM string   `json:"key_pem"`
		// KeyType: ca-create and issue, one of pki.Offered; empty for the
		// default (D345).
		KeyType string `json:"key_type"`
	}
	if !read(w, r, &req) {
		return
	}
	sub := map[string]string{
		"ca-create": control.PKICACreate, "issue": control.PKIIssue, "import-cert": control.PKIImportCert,
		"import-peer": control.PKIImportPeer, "import-trust": control.PKIImportTrust, "import-crl": control.PKIImportCRL,
		"show": control.PKIShow, "delete": control.PKIDelete,
		// A peer's request signed by a CA of the gateway, and revoked (D323).
		"sign": control.PKISign, "revoke": control.PKIRevoke,
		// A CA's revocation list signed again now (D342).
		"renew-crl": control.PKIRenewCRL,
	}[req.Action]
	if sub == "" {
		fail(w, http.StatusBadRequest, "bad_request", "unknown action")
		return
	}
	check := canWrite
	if sub == control.PKIShow {
		check = canRead
	}
	if !s.need(w, sess, check) {
		return
	}
	if len(req.PEM) > maxPEM || len(req.KeyPEM) > maxPEM {
		fail(w, http.StatusRequestEntityTooLarge, "too_large", "that is too large to be a certificate or a key")
		return
	}
	if req.KeyType != "" && (sub != control.PKICACreate && sub != control.PKIIssue || !pki.IsOffered(pki.KeyType(req.KeyType))) {
		var names []string
		for _, k := range pki.Offered {
			names = append(names, string(k))
		}
		fail(w, http.StatusBadRequest, "refused", "the key type must be one of "+strings.Join(names, ", ")+" for a CA or a certificate that the gateway makes")
		return
	}
	// What claims to be a certificate, a key or a revocation list must
	// read as one before root's process is given it.
	switch sub {
	case control.PKIImportCert, control.PKIImportPeer, control.PKIImportTrust:
		if _, err := pki.ParseCerts([]byte(req.PEM)); err != nil {
			fail(w, http.StatusBadRequest, "refused", "that is not a certificate in PEM format")
			return
		}
		if sub == control.PKIImportCert {
			if _, err := pki.ParseKey([]byte(req.KeyPEM)); err != nil {
				fail(w, http.StatusBadRequest, "refused", "that is not a private key in PEM format. If the key has a passphrase, decrypt it first")
				return
			}
		}
	case control.PKISign:
		if _, err := pki.ParseCSR([]byte(req.PEM)); err != nil {
			fail(w, http.StatusBadRequest, "refused", "that is not a certificate request (CSR) in PEM format, or its signature is not valid")
			return
		}
	case control.PKIImportCRL:
		if _, err := pki.ParseCRL([]byte(req.PEM)); err != nil {
			fail(w, http.StatusBadRequest, "refused", "that is not a certificate revocation list")
			return
		}
	}
	which := ""
	if sub == control.PKIDelete {
		which = req.Kind
	}
	resp, err := s.Backend(control.Request{By: sess.name, Role: sess.role, Op: control.OpPKI, Sub: sub, Which: which, Name: req.Name, CA: req.CA, CN: req.CN,
		SANs: req.SANs, PEM: req.PEM, KeyPEM: req.KeyPEM, KeyType: req.KeyType})
	if err != nil {
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
		return
	}
	if resp.Error != "" {
		reply(w, http.StatusBadRequest, map[string]any{"error": "refused", "message": resp.Error, "report": list(resp.Report)})
		return
	}
	// The report names the tunnels a revocation closed (D361).
	reply(w, http.StatusOK, map[string]any{"ok": true, "pem": resp.Text, "report": list(resp.Report)})
}

// ---- admin accounts ----

type accountRow struct {
	Name string `json:"name"`
	Role string `json:"role"`
	MFA  bool   `json:"mfa"`
	// Refused are the addresses logins to the account are refused from now;
	// HeldUntil, when set, is for every address it has not logged in from
	// before (D361).
	// Locked says that there is one of either; it was a lock for everybody
	// until 1.11, and stays for who reads it.
	Locked    bool          `json:"locked"`
	Refused   []refusedFrom `json:"refused"`
	HeldUntil *time.Time    `json:"held_until,omitempty"`
	// Source: "" for an account of the gateway's own, "ldap" for an admin
	// the directory knows (D279).
	Source string `json:"source"`
	// NoPassword: nobody has set a password yet, so nobody can log in (D362).
	NoPassword bool `json:"no_password,omitempty"`
	// SSH: the account may log in over SSH, with one of these keys (D362):
	// a superuser whose name a Linux account can have.
	SSH     bool     `json:"ssh"`
	SSHKeys []keyRow `json:"ssh_keys"`
}

// refusedFrom is an address, or an IPv6 /64 whose addresses failed too often
// together, and until when logins to an account are refused from there.
type refusedFrom struct {
	Address string    `json:"address"` // "": the gateway itself (sudo)
	Until   time.Time `json:"until"`
}

func (s *Server) accountRow(a accounts.Account) accountRow {
	row := accountRow{Name: a.Name, Role: a.Role, MFA: a.MFA, Refused: []refusedFrom{}, Source: a.Source, NoPassword: a.NoPassword}
	for _, r := range s.Accounts.Refusals(a.Name) {
		row.Refused = append(row.Refused, refusedFrom{r.Address, r.Until})
	}
	if !a.Held.IsZero() {
		row.HeldUntil = &a.Held
	}
	row.SSHKeys, row.SSH = s.keyRows(a)
	row.Locked = len(row.Refused) > 0 || row.HeldUntil != nil
	return row
}

func accountError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, accounts.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found", err.Error())
	default:
		fail(w, http.StatusBadRequest, "refused", err.Error())
	}
}

// accountsGet lists the accounts. Only a superuser administers accounts.
func (s *Server) accountsGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	list, err := s.Accounts.List()
	if err != nil {
		fail(w, http.StatusInternalServerError, "error", "the accounts could not be read")
		return
	}
	out := []accountRow{}
	for _, a := range list {
		out = append(out, s.accountRow(a))
	}
	s.mu.Lock()
	unread := s.keysUnread
	s.mu.Unlock()
	reply(w, http.StatusOK, map[string]any{"accounts": out, "roles": accounts.Roles, "you": sess.name, "ssh_problem": unread})
}

// accountsPost creates or changes an account.
func (s *Server) accountsPost(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	var req struct {
		Action, Name, Role, Password string
		// OwnPassword is that of who asks, again (D363).
		OwnPassword string `json:"own_password"`
	}
	if !read(w, r, &req) {
		return
	}
	// What opens a way in, or takes over somebody's, is not a session's
	// alone to do (D363): whoever holds a stolen one could otherwise give
	// its account a password they know, or make themselves another, and
	// pass every check that asks the password again.
	why := map[string]string{"create": "an account is added", "password": "an account gets a different password", "role": "an account gets a different role",
		"reset-mfa": "the second factor of an account is removed", "allow": "an admin of a server outside the gateway gets permission to log in"}[req.Action]
	if req.Action == "password" && req.Name == sess.name && sess.source == "" {
		fail(w, http.StatusBadRequest, "refused", "to change your own password, use \"Your password\" (POST /api/v1/password) and type your current password")
		return
	}
	if why != "" && !s.proven(w, sess, req.OwnPassword, why) {
		return
	}
	if req.Action == "create" || req.Action == "password" {
		done, ok := s.hashTurn(w, sess.limitKey)
		if !ok {
			return
		}
		defer done()
	}
	var err error
	switch req.Action {
	case "create":
		err = s.Accounts.Create(req.Name, req.Role, req.Password)
	case "password":
		err = s.Accounts.SetPassword(req.Name, req.Password)
	case "role":
		err = s.Accounts.SetRole(req.Name, req.Role)
	case "reset-mfa":
		err = s.Accounts.ResetMFA(req.Name)
	case "delete":
		if req.Name == sess.name {
			fail(w, http.StatusBadRequest, "refused", "you cannot delete the account you are logged in with")
			return
		}
		err = s.Accounts.Delete(req.Name)
	case "allow":
		err = s.allow(req.Name)
	default:
		fail(w, http.StatusBadRequest, "bad_request", "unknown action")
		return
	}
	if err != nil {
		accountError(w, err)
		return
	}
	audit(sess.name, sess.from, "account %s: %s", req.Name, accountChange(req.Action, req.Role))
	s.accountsChanged()
	// A changed account ends its sessions. Of one's own, the one this was
	// asked with goes on, and every other one ends (D363): somebody else may
	// hold it, and be the reason for the change. Not after another role,
	// which a session has from its login.
	switch {
	case req.Action == "create" || req.Action == "allow":
	case req.Name == sess.name && req.Action != "role":
		s.endOthers(r, sess)
	default:
		s.endSessions(req.Name)
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// allow makes the account of an admin of a RADIUS or TACACS+ server whose
// name differs from another's by its domain alone (D361).
func (s *Server) allow(name string) error {
	a, err := s.adminAuth("running")
	switch {
	case err != nil:
		return err
	case a.RADIUS != nil:
		return s.Accounts.Allow(name, accounts.SourceRADIUS)
	case a.TACACS != nil:
		return s.Accounts.Allow(name, accounts.SourceTACACS)
	case a.LDAP != nil:
		return s.Accounts.Allow(name, accounts.SourceLDAP)
	}
	return errors.New("no server outside the gateway is asked about admins")
}

// ownPassword lets any admin change their own password, on proof of the
// present one.
func (s *Server) ownPassword(w http.ResponseWriter, r *http.Request, sess *session) {
	var req struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if !read(w, r, &req) {
		return
	}
	if a, err := s.Accounts.Get(sess.name); err == nil && a.Source != "" {
		accountError(w, accounts.ErrExternal)
		return
	}
	// What is wrong with the new one is said before anything is hashed.
	if err := accounts.CheckPassword(req.New); err != nil {
		accountError(w, err)
		return
	}
	if !s.ownProven(w, sess, req.Old, "a new password of their own", http.StatusUnauthorized, "refused", "the current password is not correct") {
		return
	}
	done, ok := s.hashTurn(w, sess.limitKey)
	if !ok {
		return
	}
	err := s.Accounts.SetPassword(sess.name, req.New)
	done()
	if err != nil {
		accountError(w, err)
		return
	}
	audit(sess.name, sess.from, "changed their own password")
	// Every other session of the account ends: one opened with the old
	// password must not outlive it.
	s.endOthers(r, sess)
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}
