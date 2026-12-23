// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import "bytes"

// Secrets are write-only: no answer may tell whether one that is typed is
// the one that is stored (D363). What follows looks at a configuration as it
// was sent, before RestoreSecrets puts the stored ones in: a secret that is
// no placeholder was typed.

// SecretTyped reports whether the configuration, as it was sent, holds a
// secret that was typed.
func (c *Config) SecretTyped() bool {
	a, err1 := c.Marshal()
	b, err2 := c.Redact().Marshal()
	return err1 != nil || err2 != nil || !bytes.Equal(a, b)
}

// SameTypedSecrets says where two secrets that must differ were typed alike,
// in words. One that is stored is not compared: the answer would say what it
// is.
func (c *Config) SameTypedSecrets() []string {
	same := func(a, b string) bool { return a != "" && a == b && a != Redacted }
	var out []string
	for i := range c.VPNConnections {
		if a := c.VPNConnections[i].Auth; same(a.PSK, a.PeerPSK) {
			out = append(out, "VPN Connection "+c.VPNConnections[i].Name+": the two pre-shared keys are the same. Give only one key")
		}
	}
	if c.SNMP != nil {
		for _, u := range c.SNMP.Users {
			if same(u.AuthPassword, u.PrivacyPassword) {
				out = append(out, "SNMP user "+u.Name+": the authentication passphrase and the privacy passphrase must be different")
			}
		}
	}
	return out
}

// ShortTypedSecrets names the secrets shared with RADIUS and TACACS+ servers
// that were typed and are too short (D361). One stored before may be
// shorter, and stays with the placeholder.
func (c *Config) ShortTypedSecrets() []string {
	var out []string
	if a := c.AdminAuth; a != nil {
		if a.RADIUS != nil && ShortSecret(a.RADIUS.Secret) {
			out = append(out, "RADIUS authentication: a new shared secret must have at least 16 characters. Random characters are best")
		}
		if a.TACACS != nil && ShortSecret(a.TACACS.Secret) {
			out = append(out, "TACACS+ authentication: a new shared key must have at least 16 characters. Random characters are best")
		}
	}
	return out
}

// NotShown stands at the end of a configuration text that was given to a
// role below superuser.
const NotShown = "# Only a superuser can see and set admin_authentication (LDAP, RADIUS and TACACS+).\n# It is not shown here. When you save this text, its settings do not change.\n"

// TextFor is the configuration as text for an admin: the secrets as the
// placeholder, and below superuser without admin_authentication, where
// admins are known beside the gateway and what gives them their roles
// (D363).
func (c *Config) TextFor(superuser bool) (string, error) {
	out, hidden := c.Redact(), false
	if !superuser && out.AdminAuth != nil {
		out.AdminAuth, hidden = nil, true
	}
	b, err := out.Marshal()
	if hidden {
		b = append(b, NotShown...)
	}
	return string(b), err
}

// KeepSuperuserParts checks a text that a role below superuser sent, before
// RestoreSecrets, against the candidate it is to replace, and puts in what
// only a superuser may change. It returns what the text tried to change.
// The candidate's secrets are not looked at: a placeholder stays one, and
// anything else is a change, right or wrong (D363).
func (c *Config) KeepSuperuserParts(cand *Config) []string {
	var parts []string
	if c.AdminAuth != nil {
		parts = append(parts, "LDAP, RADIUS and TACACS+ authentication: do not put admin_authentication in the text. Its settings do not change")
	}
	c.AdminAuth = cand.AdminAuth
	was := cand.Redact()
	was.AdminAuth = cand.AdminAuth
	parts = append(parts, c.SuperuserParts(was)...)
	if len(parts) == 0 {
		c.Backups = cand.Backups
	}
	return parts
}
