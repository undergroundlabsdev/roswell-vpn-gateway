// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"net/netip"
	"regexp"
	"strings"
)

// SNMP is the gateway as a monitoring system sees it (D244): read only,
// SNMP version 3 only, and every user both authenticated and encrypted.
// It answers on the management interfaces that are open to the service
// "snmp" (System.Services), to the managers named here and to nobody else.
type SNMP struct {
	Enabled  bool   `yaml:"enabled,omitempty"`
	Contact  string `yaml:"contact,omitempty"`
	Location string `yaml:"location,omitempty"`
	// Managers are the monitoring systems that may ask: addresses or
	// networks. None: nobody is answered.
	Managers []string   `yaml:"managers,omitempty"`
	Users    []SNMPUser `yaml:"users,omitempty"`
}

// SNMPUser is one user of SNMP version 3 (USM).
type SNMPUser struct {
	Name    string `yaml:"name"`
	Comment string `yaml:"comment,omitempty"`
	// Auth is the authentication protocol: sha256 (the default), sha384, sha512.
	Auth         string `yaml:"auth,omitempty"`
	AuthPassword string `yaml:"auth_password"`
	// Privacy is the encryption: aes128 (the default), aes256.
	Privacy         string `yaml:"privacy,omitempty"`
	PrivacyPassword string `yaml:"privacy_password"`
}

// The protocols offered. MD5, SHA-1 and DES are not (SPEC §11).
const (
	SNMPAuthSHA256 = "sha256"
	SNMPAuthSHA384 = "sha384"
	SNMPAuthSHA512 = "sha512"
	SNMPPrivAES128 = "aes128"
	SNMPPrivAES256 = "aes256"
)

// AuthOf and PrivacyOf return the protocols, the defaults written out.
func (u SNMPUser) AuthOf() string {
	if u.Auth == "" {
		return SNMPAuthSHA256
	}
	return u.Auth
}
func (u SNMPUser) PrivacyOf() string {
	if u.Privacy == "" {
		return SNMPPrivAES128
	}
	return u.Privacy
}

// On reports whether SNMP runs.
func (s *SNMP) On() bool { return s != nil && s.Enabled }

// ManagerNets returns the managers as networks.
func (s *SNMP) ManagerNets() []netip.Prefix {
	var out []netip.Prefix
	if s == nil {
		return nil
	}
	for _, m := range s.Managers {
		if p, err := netip.ParsePrefix(m); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(m); err == nil && a.Zone() == "" {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

var (
	snmpUserName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)
	// A passphrase goes between quotes into the SNMP daemon's file: what
	// could end the quotes or the line is not taken.
	snmpPassword = regexp.MustCompile("^[!#-\\[\\]-~]{8,64}$")
	snmpText     = regexp.MustCompile(`^[A-Za-z0-9 _.,:;@/()+#&'-]{0,120}$`)
)

func (c *Config) validateSNMP(ps *problems) {
	s := c.SNMP
	if s == nil {
		return
	}
	const where = "SNMP"
	for what, v := range map[string]string{"contact": s.Contact, "location": s.Location} {
		if !snmpText.MatchString(v) {
			ps.add(where, "the %s may have up to 120 letters, digits, spaces and . , : ; @ / ( ) + # & ' - _", what)
		}
	}
	for _, m := range s.Managers {
		p, perr := netip.ParsePrefix(m)
		a, aerr := netip.ParseAddr(m)
		switch {
		case perr == nil && p != p.Masked():
			ps.add(where, "manager %s has bits set beyond its length; did you mean %s?", m, p.Masked())
		case perr != nil && (aerr != nil || a.Zone() != ""):
			ps.add(where, "manager %q is not an address or a network such as 10.1.2.3 or 10.1.2.0/24", m)
		}
	}
	seen := map[string]bool{}
	for _, u := range s.Users {
		uw := where + " user " + u.Name
		if !snmpUserName.MatchString(u.Name) {
			ps.add(uw, "the name must begin with a letter and have up to 32 letters, digits, - and _")
		}
		if seen[u.Name] {
			ps.add(uw, "there are two users of this name")
		}
		seen[u.Name] = true
		if a := u.AuthOf(); a != SNMPAuthSHA256 && a != SNMPAuthSHA384 && a != SNMPAuthSHA512 {
			ps.add(uw, "the authentication protocol is sha256, sha384 or sha512")
		}
		if p := u.PrivacyOf(); p != SNMPPrivAES128 && p != SNMPPrivAES256 {
			ps.add(uw, "the privacy protocol is aes128 or aes256")
		}
		for what, pw := range map[string]string{"authentication": u.AuthPassword, "privacy": u.PrivacyPassword} {
			if pw != Redacted && !snmpPassword.MatchString(pw) {
				ps.add(uw, "the %s passphrase has 8 to 64 characters, without spaces, quotes and backslashes", what)
			}
		}
		if u.AuthPassword != "" && u.AuthPassword == u.PrivacyPassword && u.AuthPassword != Redacted {
			ps.add(uw, "the authentication and the privacy passphrase must differ")
		}
		if len(strings.TrimSpace(u.Comment)) > 120 {
			ps.add(uw, "the comment may have up to 120 characters")
		}
	}
	if s.Enabled {
		if len(s.Users) == 0 {
			ps.add(where, "is enabled without a user: add one, or disable it")
		}
		if len(s.Managers) == 0 {
			ps.add(where, "is enabled without a manager, so nobody would be answered: name the monitoring systems, or disable it")
		}
	}
}
