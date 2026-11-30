// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"errors"
	"net/http"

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
	// What claims to be a certificate, a key or a revocation list must
	// read as one before root's process is given it.
	switch sub {
	case control.PKIImportCert, control.PKIImportPeer, control.PKIImportTrust:
		if _, err := pki.ParseCerts([]byte(req.PEM)); err != nil {
			fail(w, http.StatusBadRequest, "refused", "that is not a certificate in PEM form")
			return
		}
		if sub == control.PKIImportCert {
			if _, err := pki.ParseKey([]byte(req.KeyPEM)); err != nil {
				fail(w, http.StatusBadRequest, "refused", "that is not a private key in PEM form (a key protected by a passphrase must be decrypted first)")
				return
			}
		}
	case control.PKISign:
		if _, err := pki.ParseCSR([]byte(req.PEM)); err != nil {
			fail(w, http.StatusBadRequest, "refused", "that is not a certificate request (CSR) in PEM form, or its signature does not hold")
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
	resp, err := s.Backend(control.Request{By: sess.name, Op: control.OpPKI, Sub: sub, Which: which, Name: req.Name, CA: req.CA, CN: req.CN,
		SANs: req.SANs, PEM: req.PEM, KeyPEM: req.KeyPEM})
	if err != nil {
		fail(w, http.StatusBadGateway, "backend", "the gateway's apply daemon does not answer")
		return
	}
	if resp.Error != "" {
		fail(w, http.StatusBadRequest, "refused", resp.Error)
		return
	}
	reply(w, http.StatusOK, map[string]any{"ok": true, "pem": resp.Text})
}

// ---- admin accounts ----

type accountRow struct {
	Name   string `json:"name"`
	Role   string `json:"role"`
	MFA    bool   `json:"mfa"`
	Locked bool   `json:"locked"`
	// Source: "" for an account of the gateway's own, "ldap" for an admin
	// the directory knows (D279).
	Source string `json:"source"`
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
		out = append(out, accountRow{a.Name, a.Role, a.MFA, !a.Locked.IsZero(), a.Source})
	}
	reply(w, http.StatusOK, map[string]any{"accounts": out, "roles": accounts.Roles, "you": sess.name})
}

// accountsPost creates or changes an account.
func (s *Server) accountsPost(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	var req struct{ Action, Name, Role, Password string }
	if !read(w, r, &req) {
		return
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
	default:
		fail(w, http.StatusBadRequest, "bad_request", "unknown action")
		return
	}
	if err != nil {
		accountError(w, err)
		return
	}
	audit(sess.name, sess.from, "account %s: %s", req.Name, accountChange(req.Action, req.Role))
	// A changed account ends its sessions; one's own goes on.
	if req.Action != "create" && req.Name != sess.name {
		s.endSessions(req.Name)
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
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
	if _, err := s.Accounts.CheckPasswordOf(sess.name, req.Old); err != nil {
		if errors.Is(err, accounts.ErrLocked) {
			fail(w, http.StatusTooManyRequests, "locked", err.Error())
			return
		}
		fail(w, http.StatusUnauthorized, "refused", "the present password is not right")
		return
	}
	if err := s.Accounts.SetPassword(sess.name, req.New); err != nil {
		accountError(w, err)
		return
	}
	audit(sess.name, sess.from, "changed their own password")
	// Every other session of the account ends: one opened with the old
	// password must not outlive it.
	_, tok := s.find(r)
	s.mu.Lock()
	for k, v := range s.sessions {
		if v.name == sess.name && k != tok {
			delete(s.sessions, k)
			s.ended(v)
		}
	}
	s.mu.Unlock()
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}
