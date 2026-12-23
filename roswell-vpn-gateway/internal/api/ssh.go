// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/ldapauth"
	"roswell-vpn-gateway/internal/sshkey"
)

// SSH and sudo with the gateway's accounts (D321). sshd takes a public key
// and nothing else (D362): it finds the keys of a superuser in a file vgwd
// writes, and then asks here, through a PAM module of the product's own and
// vgw-auth, as root, whether the account may log in now and with that key.
// sudo asks the password, through the same two, and it is checked by the
// browser's own handler, with its limits. Only superusers get in (D322).

// sshAllowed: the roles that may log in over SSH, to a shell with sudo.
// A shell with sudo is root, so superusers alone (D322): an admin as root
// would reach what the web keeps from admins (the backups, the keys, the
// account store, the audit record).
func sshAllowed(role string) bool {
	return role == accounts.RoleSuperuser
}

// sudoFailed is loginFailed for sudo, which has no address and is counted
// by itself (D361).
const sudoFailed = "the password is not correct. Or, after too many wrong passwords, the gateway refuses sudo for this account for some time"

// sshAnswer is what vgw-auth is told: ok (with the role), no (with why, for
// the person at sudo's prompt), code (with the ticket the code comes back
// with), or skip: not the gateway's to decide.
type sshAnswer struct {
	Result  string `json:"result"`
	Role    string `json:"role,omitempty"`
	Ticket  string `json:"ticket,omitempty"`
	Message string `json:"message,omitempty"`
}

// inner runs a handler of the login as if the web server asked it. For sudo,
// which has no remote address, it asks as root: sudo counts for each
// account by itself, failures elsewhere do not hold it up, and no limit of
// one source is shared by all the admins.
func (s *Server) inner(h http.HandlerFunc, path, token string, body any, uid uint32) (int, loginReply) {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r = r.WithContext(WithPeer(r.Context(), uid))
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
		fail(w, http.StatusForbidden, "forbidden", "only root on the gateway can do this")
		return
	}
	var in struct{ Step, Service, Name, Password, From, Ticket, Code, Key string }
	if !read(w, r, &in) {
		return
	}
	switch in.Step {
	case "password":
		if in.Service == "sshd" {
			s.oldLogin(w, in.Name, in.Password, in.From)
			return
		}
		s.sudoLogin(w, in.Service, in.Name, in.Password)
	case "code":
		s.oldLoginCode(w, in.Name, in.From, in.Ticket, in.Code)
	case "account":
		s.keyLogin(w, in.Name, in.From, nil)
	case "session":
		s.keyLogin(w, in.Name, in.From, &in.Key)
	default:
		fail(w, http.StatusBadRequest, "bad_request", "the step must be password, code, account or session")
	}
}

// sudoLogin checks the password sudo asked for.
func (s *Server) sudoLogin(w http.ResponseWriter, service, name, password string) {
	const from = "the gateway"
	no := func(msg string) {
		audit(name, from, "sudo refused: %s", msg)
		reply(w, http.StatusOK, sshAnswer{Result: "no", Message: msg})
	}
	if service != "sudo" && service != "sudo-i" {
		no("a password is taken by sudo alone")
		return
	}
	// A name the gateway has no account for is not the gateway's: the
	// system's own passwords decide (a Debian user of the machine).
	acct, err := s.Accounts.Get(strings.ToLower(strings.TrimSpace(name)))
	if err != nil {
		reply(w, http.StatusOK, sshAnswer{Result: "skip"})
		return
	}
	code, out := s.inner(s.login, "/api/v1/login", "", map[string]string{"name": s.askedAs(acct), "password": password, "from": "127.0.0.1"}, 0)
	if code != http.StatusOK {
		reply(w, http.StatusOK, sshAnswer{Result: "no", Message: sudoFailed})
		return
	}
	// sudo asks the password alone: it was right, and the account's role
	// decides, whatever the login still wanted.
	s.drop(out.Token)
	a, err := s.Accounts.Get(out.Name)
	switch {
	case err != nil:
		no("the account is gone")
	case a.Name != acct.Name:
		no("the password is that of another admin of the directory, " + a.Name)
	case !sshAllowed(a.Role):
		no("the role " + a.Role + " may not use sudo")
	default:
		// The login is complete: the typing errors before it are over (D364).
		s.Accounts.LoginDone(a.Name, "")
		audit(a.Name, from, "sudo: accepted, role %s", a.Role)
		reply(w, http.StatusOK, sshAnswer{Result: "ok", Role: a.Role})
	}
}

// oldLogin checks the password that sshd asks for with the settings of a
// release before 1.12 (D321), and then oldLoginCode the code. SSH asks for
// neither any more (D362). But at an upgrade those settings are in force
// until its end, and after it when one of its steps failed, as a whole:
// the superusers' Linux accounts have no password of their own and nobody
// had a key yet, so without an answer here SSH would be shut for them
// (D364). The limits are those of the login page.
func (s *Server) oldLogin(w http.ResponseWriter, name, password, from string) {
	acct, err := s.Accounts.Get(strings.ToLower(strings.TrimSpace(name)))
	if err != nil {
		reply(w, http.StatusOK, sshAnswer{Result: "skip"})
		return
	}
	code, out := s.inner(s.login, "/api/v1/login", "", map[string]string{"name": s.askedAs(acct), "password": password, "from": from}, s.WebUID)
	if code != http.StatusOK {
		reply(w, http.StatusOK, sshAnswer{Result: "no", Message: loginFailed})
		return
	}
	// A role that may not log in over SSH is told so before its code is
	// asked.
	if out.Next == "code" && out.Name == acct.Name && sshAllowed(roleNow(s, acct.Name)) {
		reply(w, http.StatusOK, sshAnswer{Result: "code", Ticket: out.Token})
		return
	}
	s.drop(out.Token)
	s.oldLoginDone(w, acct.Name, from, out)
}

func (s *Server) oldLoginCode(w http.ResponseWriter, name, from, ticket, code string) {
	status, out := s.inner(s.loginCode, "/api/v1/login/code", ticket, map[string]string{"code": code}, s.WebUID)
	if status != http.StatusOK {
		s.drop(ticket)
		reply(w, http.StatusOK, sshAnswer{Result: "no", Message: loginFailed})
		return
	}
	s.drop(out.Token)
	s.oldLoginDone(w, strings.ToLower(strings.TrimSpace(name)), from, out)
}

// oldLoginDone answers a login with everything the gateway asks, or one that
// cannot be finished over SSH.
func (s *Server) oldLoginDone(w http.ResponseWriter, name, from string, out loginReply) {
	why := ""
	switch role := roleNow(s, name); {
	case out.Name != name:
		why = "the login is that of another account, " + out.Name
	case !sshAllowed(role):
		why = "the role " + role + " may not log in over SSH"
	case out.Next == "enrol":
		why = "set up the second factor in the web interface first"
	case out.Next != "":
		why = "this login cannot be finished over SSH"
	}
	if why != "" {
		audit(name, fromAddr(from), "ssh refused: %s", why)
		reply(w, http.StatusOK, sshAnswer{Result: "no", Message: why})
		return
	}
	audit(name, fromAddr(from), "ssh: accepted with password and code, role %s", accounts.RoleSuperuser)
	reply(w, http.StatusOK, sshAnswer{Result: "ok", Role: accounts.RoleSuperuser})
}

// roleNow is the role an account has, "" for none.
func roleNow(s *Server, name string) string {
	a, err := s.Accounts.Get(name)
	if err != nil {
		return ""
	}
	return a.Role
}

// keyLogin says whether an account whose key sshd has just verified may log
// in. The file sshd took the key from follows the accounts within seconds;
// this is the state now. sshd asks twice: before it lets the client in, when
// it does not say yet which key it was, and when it opens the session, with
// the key (proof), which then goes into the audit record. What is refused is
// told to the log alone: the person at the other end learns nothing from it.
func (s *Server) keyLogin(w http.ResponseWriter, name, from string, proof *string) {
	from = fromAddr(from)
	no := func(why string) {
		audit(name, from, "ssh refused: %s", why)
		reply(w, http.StatusOK, sshAnswer{Result: "no"})
	}
	// A store that was lost and made anew says nothing about who may (D364).
	if known, err := s.Accounts.HasSuperuser(); err != nil || !known {
		fail(w, http.StatusInternalServerError, "error", "the accounts of the gateway are not available")
		return
	}
	a, err := s.Accounts.Get(name)
	if errors.Is(err, accounts.ErrNotFound) {
		no("the gateway has no account of this name any more")
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "error", "the accounts could not be read")
		return
	}
	if !sshAllowed(a.Role) {
		no("the role " + a.Role + " may not log in over SSH")
		return
	}
	have, err := s.Accounts.Keys(a.Name)
	if err != nil {
		fail(w, http.StatusInternalServerError, "error", "the accounts could not be read")
		return
	}
	if len(have) == 0 {
		no("the account has no SSH key any more")
		return
	}
	if proof == nil {
		if why := s.directoryRefuses(a); why != "" {
			no(why)
			return
		}
		reply(w, http.StatusOK, sshAnswer{Result: "ok", Role: a.Role})
		return
	}
	key, err := provedKey(*proof)
	if err != nil {
		no(err.Error())
		return
	}
	i := slices.IndexFunc(have, func(h accounts.SSHKey) bool { return h.Text() == key.Text() })
	if i < 0 {
		no("the key " + key.Fingerprint() + " is not one of the account's")
		return
	}
	audit(a.Name, from, "ssh: accepted, role %s, key %s", a.Role, keyName(have[i].Key))
	reply(w, http.StatusOK, sshAnswer{Result: "ok", Role: a.Role})
}

// provedKey reads what sshd says it accepted (SSH_AUTH_INFO_0): a line for
// each method, "publickey ssh-ed25519 AAAA...".
func provedKey(proof string) (sshkey.Key, error) {
	for _, l := range strings.Split(proof, "\n") {
		if rest, ok := strings.CutPrefix(l, "publickey "); ok {
			if k, err := sshkey.Parse(rest); err == nil {
				return k, nil
			}
			return sshkey.Key{}, errors.New("sshd accepted something that is not a key of the gateway's")
		}
	}
	return sshkey.Key{}, errors.New("sshd did not say which key it accepted")
}

// keyName is a key for the log: its name and its fingerprint, which is what
// sshd's own lines have.
func keyName(k sshkey.Key) string {
	if k.Comment == "" {
		return k.Fingerprint()
	}
	return k.Comment + " (" + k.Fingerprint() + ")"
}

// askedAs is the name a directory knows the admin of an account by: the one
// of the last login, on either member of a cluster (D364). The account keeps
// its own when the entry is renamed (D361), and SSH and sudo know no other.
func (s *Server) askedAs(a accounts.Account) string {
	if a.Source == "" {
		return a.Name
	}
	s.takeUsedCodes()
	return s.Accounts.LoginName(a.Name)
}

// directoryRefuses asks the directory that knows an admin whether it still
// does, as Recheck does for the web sessions: gone, disabled, or with
// another role, and the key alone no longer logs in. A directory that
// cannot be asked refuses nobody: it may be the reason the admin is on the
// gateway; the log says so (D363). RADIUS and TACACS+ cannot be asked about
// somebody without the password; the role is the one of the last login
// there, and sudo asks the password there. One that is switched off has no
// admins any more (D363).
func (s *Server) directoryRefuses(a accounts.Account) string {
	if a.Source == "" {
		return ""
	}
	set, err := s.adminAuth("running")
	if err != nil {
		log.Printf("ssh: whether %s is still an admin of %s could not be asked: %v", a.Name, sourceName(a.Source), err)
		return ""
	}
	l := set.LDAP
	if on := map[string]bool{accounts.SourceLDAP: l != nil, accounts.SourceRADIUS: set.RADIUS != nil, accounts.SourceTACACS: set.TACACS != nil}; !on[a.Source] {
		return sourceName(a.Source) + " is not asked about admins any more"
	} else if a.Source != accounts.SourceLDAP {
		return ""
	}
	res, refused, err := s.askDirectory(l, s.askedAs(a), "", false)
	var un *ldapauth.Unreachable
	switch {
	case errors.As(err, &un):
		log.Printf("ssh: the directory could not be asked whether %s is still an admin: %s", a.Name, oneLine(un.Detail))
		return ""
	case err != nil:
		return "the directory does not accept the admin any more (" + refused + ")"
	case !s.Accounts.Is(a.Name, identityOf(res)):
		return "the name is another entry's in the directory now"
	}
	if role := roleOf(l, res.Groups); !sshAllowed(role) {
		if role == "" {
			return "in no group that gives a role any more"
		}
		return "the directory now gives the role " + role
	}
	return ""
}
