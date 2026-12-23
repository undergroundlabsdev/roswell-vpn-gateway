// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"

	"roswell-vpn-gateway/internal/config"
)

// SNMP through the API (D244): the settings, and the users of SNMP
// version 3. A passphrase is never sent out: a placeholder stands for one
// that is set, and sent back it keeps the one there is.

// SNMP is the settings; Users are read only here.
type SNMP struct {
	Enabled  bool       `json:"enabled"`
	Contact  string     `json:"contact"`
	Location string     `json:"location"`
	Managers []string   `json:"managers"`
	Users    []SNMPUser `json:"users"`
}

// SNMPUser is one user.
type SNMPUser struct {
	Name            string `json:"name"`
	Comment         string `json:"comment"`
	Auth            string `json:"auth"`    // sha256 | sha384 | sha512
	Privacy         string `json:"privacy"` // aes128 | aes256
	AuthPassword    string `json:"auth_password"`
	PrivacyPassword string `json:"privacy_password"`
}

func snmpOf(c *config.Config) SNMP {
	out := SNMP{Managers: []string{}, Users: []SNMPUser{}}
	s := c.SNMP
	if s == nil {
		return out
	}
	out.Enabled, out.Contact, out.Location, out.Managers = s.Enabled, s.Contact, s.Location, list(s.Managers)
	for _, u := range s.Users {
		out.Users = append(out.Users, SNMPUser{Name: u.Name, Comment: u.Comment, Auth: u.AuthOf(), Privacy: u.PrivacyOf(),
			AuthPassword: config.Redacted, PrivacyPassword: config.Redacted})
	}
	return out
}

func (s *Server) snmpGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	reply(w, http.StatusOK, snmpOf(c))
}

// snmpPut sets the settings; the users stay.
func (s *Server) snmpPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in SNMP
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.SNMP{Enabled: in.Enabled, Contact: in.Contact, Location: in.Location, Managers: in.Managers}
	if c.SNMP != nil {
		n.Users = c.SNMP.Users
	}
	c.SNMP = &n
	// Nothing set at all is nothing in the file.
	if !n.Enabled && n.Contact == "" && n.Location == "" && len(n.Managers) == 0 && len(n.Users) == 0 {
		c.SNMP = nil
	}
	s.store(w, r, sess, c)
}

// snmpUserPut adds a user or replaces one.
func (s *Server) snmpUserPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in SNMPUser
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	if c.SNMP == nil {
		c.SNMP = &config.SNMP{}
	}
	c.Typed = typed(in.AuthPassword, in.PrivacyPassword)
	n := config.SNMPUser{Name: in.Name, Comment: in.Comment, Auth: in.Auth, AuthPassword: in.AuthPassword, Privacy: in.Privacy, PrivacyPassword: in.PrivacyPassword}
	// The defaults are not written out.
	if n.Auth == config.SNMPAuthSHA256 {
		n.Auth = ""
	}
	if n.Privacy == config.SNMPPrivAES128 {
		n.Privacy = ""
	}
	if same := (&config.Config{SNMP: &config.SNMP{Users: []config.SNMPUser{n}}}).SameTypedSecrets(); len(same) > 0 {
		reply(w, http.StatusOK, map[string]any{"saved": false, "problems": same})
		return
	}
	found := false
	for i := range c.SNMP.Users {
		old := &c.SNMP.Users[i]
		if old.Name != n.Name {
			continue
		}
		// A passphrase left as the placeholder keeps its present value.
		if n.AuthPassword == config.Redacted {
			n.AuthPassword = old.AuthPassword
		}
		if n.PrivacyPassword == config.Redacted {
			n.PrivacyPassword = old.PrivacyPassword
		}
		*old, found = n, true
	}
	if !found {
		if n.AuthPassword == config.Redacted || n.PrivacyPassword == config.Redacted {
			fail(w, http.StatusBadRequest, "bad_request", "a new user must have the two passphrases")
			return
		}
		c.SNMP.Users = append(c.SNMP.Users, n)
	}
	s.store(w, r, sess, c)
}

func (s *Server) snmpUserDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	name := r.PathValue("name")
	if c.SNMP == nil {
		fail(w, http.StatusNotFound, "not_found", "there is no SNMP user with that name")
		return
	}
	kept := c.SNMP.Users[:0]
	for _, u := range c.SNMP.Users {
		if u.Name != name {
			kept = append(kept, u)
		}
	}
	if len(kept) == len(c.SNMP.Users) {
		fail(w, http.StatusNotFound, "not_found", "there is no SNMP user with that name")
		return
	}
	c.SNMP.Users = kept
	s.store(w, r, sess, c)
}
