// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

const ldapText = `
admin_authentication:
  ldap:
    enabled: true
    servers: [ldap1.lab.test, "10.1.2.3:1636"]
    trusted_ca: lab-ldap
    bind_dn: cn=gateway,ou=services,dc=lab,dc=test
    bind_password: a secret of the directory
    base_dn: dc=lab,dc=test
    roles:
      - {group: "cn=vpn-admins,ou=groups,dc=lab,dc=test", role: superuser}
      - {group: "cn=noc,ou=groups,dc=lab,dc=test", role: operator}
`

func TestLDAPSettings(t *testing.T) {
	c, err := Parse([]byte(ldapText))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	l := c.LDAPOn()
	if l == nil || l.SecurityOf() != LDAPS || l.LoginAttributeOf() != "uid" {
		t.Fatalf("%+v", l)
	}
	if hp, host := l.Address("ldap1.lab.test"); hp != "ldap1.lab.test:636" || host != "ldap1.lab.test" {
		t.Fatal(hp, host)
	}
	if hp, host := l.Address("10.1.2.3:1636"); hp != "10.1.2.3:1636" || host != "10.1.2.3" {
		t.Fatal(hp, host)
	}
	// The highest role of the groups; none when no group gives one.
	if r := l.LDAPRoleOf([]string{"CN=NOC, OU=Groups, DC=lab, DC=test", "cn=vpn-admins,ou=groups,dc=lab,dc=test"}); r != "superuser" {
		t.Fatal(r)
	}
	if r := l.LDAPRoleOf([]string{"cn=staff,ou=groups,dc=lab,dc=test"}); r != "" {
		t.Fatal(r)
	}
	// The password is shown nowhere, and comes back from what is in force.
	red := c.Redact()
	if b, _ := red.Marshal(); strings.Contains(string(b), "a secret of the directory") || !strings.Contains(string(b), "bind_password: '********'") && !strings.Contains(string(b), `bind_password: "********"`) {
		t.Fatalf("%s", b)
	}
	if missing := red.RestoreSecrets(c); len(missing) != 0 || red.AdminAuth.LDAP.BindPassword != "a secret of the directory" {
		t.Fatalf("%v %q", missing, red.AdminAuth.LDAP.BindPassword)
	}
	// Never to another server: the kept password is for the servers it
	// was entered for (D293).
	moved := c.Redact()
	moved.AdminAuth.LDAP.Servers = append([]string{"ldap.evil.example"}, moved.AdminAuth.LDAP.Servers...)
	if missing := moved.RestoreSecrets(c); len(missing) != 1 || moved.AdminAuth.LDAP.BindPassword == "a secret of the directory" {
		t.Fatalf("restored for another server: %v %q", missing, moved.AdminAuth.LDAP.BindPassword)
	}
	if users := c.TrustedCAUsers("lab-ldap"); len(users) != 1 || users[0] != "LDAP authentication" {
		t.Fatalf("%v", users)
	}
}

func TestLDAPSettingsThatAreRefused(t *testing.T) {
	for change, want := range map[string]string{
		"servers: [ldap1.lab.test, \"10.1.2.3:1636\"]|servers: []":        "it is enabled, but it has no server",
		"servers: [ldap1.lab.test, \"10.1.2.3:1636\"]|servers: [\"a b\"]": "is not a host name or an address",
		"    base_dn: dc=lab,dc=test\n|":                                  "it is enabled, but it has no base for the search",
		"    bind_password: a secret of the directory\n|":                 "give the distinguished name and the password of the search account, or give neither of them",
		"role: operator|role: root":                                       "the role must be one of",
		"    trusted_ca: lab-ldap\n|    security: plain\n":                "ldaps or starttls",
		"group: \"cn=noc,ou=groups,dc=lab,dc=test\"|group: noc":           "is not a distinguished name",
	} {
		old, new, _ := strings.Cut(change, "|")
		text := strings.Replace(ldapText, old, new, 1)
		if text == ldapText {
			t.Fatalf("%q changes nothing", change)
		}
		c, err := Parse([]byte(text))
		if err != nil {
			t.Fatalf("%q: %v", change, err)
		}
		if ps := said(c); !strings.Contains(ps, want) {
			t.Errorf("%q: want %q in:\n%s", change, want, ps)
		}
	}
	// Without any group nobody could log in.
	i := strings.Index(ldapText, "    roles:")
	c, _ := Parse([]byte(ldapText[:i]))
	if ps := said(c); !strings.Contains(ps, "it is enabled, but no group gives a role") {
		t.Errorf("%s", ps)
	}
}

func said(c *Config) string {
	var b strings.Builder
	for _, p := range c.Validate() {
		b.WriteString(p.String() + "\n")
	}
	return b.String()
}

const tacacsText = `
admin_authentication:
  tacacs:
    enabled: true
    servers: [tacacs.lab.test, "10.1.2.4:4949"]
    secret: a-key-of-the-tacacs-server
    accounting: true
    roles:
      - {value: "15", role: superuser}
      - {value: "7", role: operator}
`

func TestTACACSSettings(t *testing.T) {
	c, err := Parse([]byte(tacacsText))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	tc := c.TACACSOn()
	if tc == nil || tc.ServiceOf() != "shell" || tc.RoleAttributeOf() != "priv-lvl" || !tc.Accounting {
		t.Fatalf("%+v", tc)
	}
	if a := tc.Address("tacacs.lab.test"); a != "tacacs.lab.test:49" {
		t.Fatal(a)
	}
	if a := tc.Address("10.1.2.4:4949"); a != "10.1.2.4:4949" {
		t.Fatal(a)
	}
	if r := tc.RoleOf([]string{"7", "15"}); r != "superuser" {
		t.Fatal(r)
	}
	if r := tc.RoleOf([]string{"1"}); r != "" {
		t.Fatal(r)
	}
	// The key is shown nowhere, and comes back only for the same servers.
	red := c.Redact()
	if b, _ := red.Marshal(); strings.Contains(string(b), "a-key-of-the-tacacs-server") {
		t.Fatalf("%s", b)
	}
	if missing := red.RestoreSecrets(c); len(missing) != 0 || red.AdminAuth.TACACS.Secret != "a-key-of-the-tacacs-server" {
		t.Fatalf("%v %q", missing, red.AdminAuth.TACACS.Secret)
	}
	moved := c.Redact()
	moved.AdminAuth.TACACS.Servers = []string{"tacacs.evil.example"}
	if missing := moved.RestoreSecrets(c); len(missing) != 1 || moved.AdminAuth.TACACS.Secret == "a-key-of-the-tacacs-server" {
		t.Fatalf("restored for another server: %v %q", missing, moved.AdminAuth.TACACS.Secret)
	}
	// Only a superuser changes it (D293).
	o, _ := Parse([]byte(tacacsText))
	o.AdminAuth.TACACS.Roles[1].Role = "superuser"
	if parts := c.SuperuserParts(o); len(parts) != 1 || parts[0] != "TACACS+ authentication" {
		t.Fatalf("%v", parts)
	}
}

func TestTACACSSettingsThatAreRefused(t *testing.T) {
	for change, want := range map[string]string{
		"servers: [tacacs.lab.test, \"10.1.2.4:4949\"]|servers: []": "it is enabled, but it has no server",
		"    secret: a-key-of-the-tacacs-server\n|":                 "it is enabled, but it has no shared key",
		"secret: a-key-of-the-tacacs-server|secret: short":          "8 to 128 characters",
		"    accounting: true\n|    service: \"shell=x\"\n":         "the service must be a name",
		"    accounting: true\n|    role_attribute: \"priv lvl\"\n": "the role attribute must be a name",
		"role: operator|role: root":                                 "the role must be one of",
	} {
		old, new, _ := strings.Cut(change, "|")
		text := strings.Replace(tacacsText, old, new, 1)
		if text == tacacsText {
			t.Fatalf("%q changes nothing", change)
		}
		c, err := Parse([]byte(text))
		if err != nil {
			t.Fatalf("%q: %v", change, err)
		}
		if ps := said(c); !strings.Contains(ps, want) {
			t.Errorf("%q: want %q in:\n%s", change, want, ps)
		}
	}
}

// A file written while single sign-on existed still reads, without it
// (D299); anything else unknown is still an error.
func TestSingleSignOnOfAnEarlierReleaseIsDropped(t *testing.T) {
	text := tacacsText + "  saml:\n    enabled: true\n    entity_id: https://vpn.lab.test\n    roles:\n      - {value: vpn-admins, role: superuser}\n"
	c, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if c.AdminAuth == nil || c.AdminAuth.TACACS == nil || len(c.AdminAuth.TACACS.Roles) != 2 {
		t.Fatalf("%+v", c.AdminAuth)
	}
	if b, _ := c.Marshal(); strings.Contains(string(b), "saml") {
		t.Fatalf("written again with it:\n%s", b)
	}
	if _, err := Parse([]byte(tacacsText + "  kerberos:\n    enabled: true\n")); err == nil {
		t.Error("an unknown kind of server is not an error")
	}
	// Only single sign-on alone: nothing is left of admin_authentication.
	c, err = Parse([]byte("admin_authentication:\n  saml:\n    enabled: true\n"))
	if err != nil || c.TACACSOn() != nil || c.LDAPOn() != nil {
		t.Fatalf("%v %+v", err, c.AdminAuth)
	}
}
