// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"maps"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// AdminAuth is where admins are known beside the gateway's own accounts
// (SPEC §9, D279). An account of the gateway's own always comes first: a
// name that has one is never asked of a server.
type AdminAuth struct {
	LDAP   *LDAP   `yaml:"ldap,omitempty"`
	RADIUS *RADIUS `yaml:"radius,omitempty"`
	TACACS *TACACS `yaml:"tacacs,omitempty"`
}

// LDAP is a directory that knows admins: an LDAP server, or Active
// Directory through LDAP. Always over TLS, with the server's certificate
// verified (SPEC §9). The admin is looked up below the base by the login
// attribute, the password is proved by binding as the entry found, and the
// role comes from the groups the entry is in.
type LDAP struct {
	Enabled bool `yaml:"enabled,omitempty"`
	// Servers are tried in order: a host name or an address, with a port
	// when it is not the usual one (636 for LDAPS, 389 for StartTLS).
	Servers []string `yaml:"servers,omitempty"`
	// Security is "ldaps" (the default) or "starttls".
	Security string `yaml:"security,omitempty"`
	// TrustedCA names the Trusted CA that signed the servers' certificates;
	// empty: the certificate authorities the operating system trusts.
	TrustedCA string `yaml:"trusted_ca,omitempty"`
	// BindDN and BindPassword are the account the gateway searches with;
	// both empty: it searches without one.
	BindDN       string `yaml:"bind_dn,omitempty"`
	BindPassword string `yaml:"bind_password,omitempty"`
	BaseDN       string `yaml:"base_dn,omitempty"`
	// LoginAttribute holds the name an admin logs in with: uid (the
	// default), or sAMAccountName in Active Directory.
	LoginAttribute string `yaml:"login_attribute,omitempty"`
	// NoSecondFactor leaves out the gateway's own second factor for
	// admins of the directory. A directory password carries none (D69).
	NoSecondFactor bool `yaml:"no_second_factor,omitempty"`
	// NestedGroups also counts the groups an admin is in through other
	// groups. Active Directory only: it is asked with a rule of its own.
	NestedGroups bool `yaml:"nested_groups,omitempty"`
	// Roles maps groups of the directory to roles. An admin in several
	// gets the highest; one in none has no access.
	Roles []LDAPRole `yaml:"roles,omitempty"`
}

// LDAPRole gives the members of one group a role.
type LDAPRole struct {
	Group string `yaml:"group"` // the group's distinguished name
	Role  string `yaml:"role"`
}

// The ways to protect the connection.
const (
	LDAPS        = "ldaps"
	LDAPStartTLS = "starttls"
)

// AdminRoles are the roles an admin can have, most privileged first. They
// are the account store's (accounts.Roles), which a test holds them to.
var AdminRoles = []string{"superuser", "admin", "operator", "read-only", "auditor"}

// SecurityOf and LoginAttributeOf return the settings, the defaults written out.
func (l *LDAP) SecurityOf() string {
	if l.Security == "" {
		return LDAPS
	}
	return l.Security
}
func (l *LDAP) LoginAttributeOf() string {
	if l.LoginAttribute == "" {
		return "uid"
	}
	return l.LoginAttribute
}

// SuperuserParts reports which parts of the configuration that only a
// superuser may change differ between c and o (D293): where admins are
// known beside the gateway (LDAP, RADIUS, TACACS+, and their roles),
// the notice and the pictures on the login page, and the scheduled
// backups. Every page that is a superuser's alone and sets part of the
// configuration has its part here (a test holds this to it). The raw editor and anything else that
// replaces the whole configuration asks this of the candidate it replaces.
func (c *Config) SuperuserParts(o *Config) []string {
	var out []string
	same := func(a, b any) bool {
		x, errx := yaml.Marshal(a)
		y, erry := yaml.Marshal(b)
		return errx == nil && erry == nil && string(x) == string(y)
	}
	var mine, theirs AdminAuth
	if c.AdminAuth != nil {
		mine = *c.AdminAuth
	}
	if o.AdminAuth != nil {
		theirs = *o.AdminAuth
	}
	if !same(mine.LDAP, theirs.LDAP) {
		out = append(out, "LDAP authentication")
	}
	if !same(mine.RADIUS, theirs.RADIUS) {
		out = append(out, "RADIUS authentication")
	}
	if !same(mine.TACACS, theirs.TACACS) {
		out = append(out, "TACACS+ authentication")
	}
	if !same(c.LoginNotice, o.LoginNotice) {
		out = append(out, "the login notice")
	}
	if !maps.Equal(c.LoginImages, o.LoginImages) {
		out = append(out, "the pictures of the login page")
	}
	// A backup is a gateway bundle, with the gateway's keys (D320).
	if !same(c.Backups, o.Backups) {
		out = append(out, "the scheduled backups")
	}
	// Which host a login is sent to (D361), on every member of a cluster.
	if c.AsksByMD5() || o.AsksByMD5() {
		mine, theirs := map[string]string{}, map[string]string{}
		for _, v := range c.EveryView() {
			mine[v.Gateway()] = v.System.Steering()
		}
		for _, v := range o.EveryView() {
			theirs[v.Gateway()] = v.System.Steering()
		}
		differ := false
		for g, s := range mine {
			differ = differ || s != theirs[g]
		}
		for g, s := range theirs {
			differ = differ || s != mine[g]
		}
		if differ {
			out = append(out, SteeringPart)
		}
	}
	return out
}

// SteeringPart names what of the management settings is a superuser's to
// change while logins go to a RADIUS or TACACS+ server (D361).
const SteeringPart = "the management networks, routes, default gateways and name servers while RADIUS or TACACS+ authentication is enabled"

// AsksByMD5 reports whether admins are asked of a server that proves
// itself with a shared secret through MD5 alone (D361). Whoever can send
// such a request to a host of their own can guess the secret there, at
// leisure, and then answer as the server; LDAP's servers prove themselves
// with a certificate.
func (c *Config) AsksByMD5() bool { return c.RADIUSOn() != nil || c.TACACSOn() != nil }

// MinAuthSecret is how long a new secret shared with a RADIUS or TACACS+
// server must be (D361). One stored before may be shorter: it goes on
// working, and is warned of.
const MinAuthSecret = 16

// ShortSecret reports whether a stored secret is shorter than a new one
// may be.
func ShortSecret(s string) bool { return s != "" && s != Redacted && len(s) < MinAuthSecret }

// pkiName is a name something in the PKI can have, and no path
// (pkistore.SafeName, which a test holds this to).
var pkiName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

// LDAPOn returns the directory when admins are asked of one.
func (c *Config) LDAPOn() *LDAP {
	if c.AdminAuth == nil || c.AdminAuth.LDAP == nil || !c.AdminAuth.LDAP.Enabled {
		return nil
	}
	return c.AdminAuth.LDAP
}

// Address returns host and port of one server as it is dialled, and the
// host alone, which is the name the certificate must be for.
func (l *LDAP) Address(server string) (hostport, host string) {
	port := "636"
	if l.SecurityOf() == LDAPStartTLS {
		port = "389"
	}
	host = server
	if h, p, err := net.SplitHostPort(server); err == nil {
		host, port = h, p
	}
	return net.JoinHostPort(host, port), host
}

var (
	ldapAttr = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	// A distinguished name: at least one attribute=value, nothing that
	// cannot be typed. What it means is the directory's to say.
	ldapDN = regexp.MustCompile(`^[^=,\s][^=]*=[^\x00-\x1f]{1,400}$`)
)

func ldapServerOK(s string) bool {
	host := s
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
		host = h
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Zone() == ""
	}
	return IsHostName(host)
}

func (c *Config) validateAdminAuth(ps *problems) {
	if c.AdminAuth == nil || c.AdminAuth.LDAP == nil {
		return
	}
	l := c.AdminAuth.LDAP
	const where = "LDAP authentication"
	if len(l.Servers) > 4 {
		ps.add(where, "the maximum is 4 servers")
	}
	seen := map[string]bool{}
	for _, s := range l.Servers {
		if !ldapServerOK(s) {
			ps.add(where, "server %q is not a host name or an address. If the port is not the usual port, put it after a colon. Put an IPv6 address with a port in brackets", s)
		}
		if seen[lower(s)] {
			ps.add(where, "server %s is given two times", s)
		}
		seen[lower(s)] = true
	}
	if s := l.SecurityOf(); s != LDAPS && s != LDAPStartTLS {
		ps.add(where, "the connection must use ldaps or starttls")
	}
	if l.TrustedCA != "" && !pkiName.MatchString(l.TrustedCA) {
		ps.add(where, "%q is not the name of a trusted CA", l.TrustedCA)
	}
	if (l.BindDN == "") != (l.BindPassword == "") {
		ps.add(where, "give the distinguished name and the password of the search account, or give neither of them")
	}
	if l.BindDN != "" && !ldapDN.MatchString(l.BindDN) {
		ps.add(where, "the search account is not a distinguished name, such as cn=gateway,ou=services,dc=example,dc=com")
	}
	if len(l.BindPassword) > 256 {
		ps.add(where, "the password of the search account can have up to 256 characters")
	}
	if l.BaseDN != "" && !ldapDN.MatchString(l.BaseDN) {
		ps.add(where, "the base is not a distinguished name, such as dc=example,dc=com")
	}
	if !ldapAttr.MatchString(l.LoginAttributeOf()) {
		ps.add(where, "the login attribute must be an attribute name, such as uid or sAMAccountName")
	}
	groups := map[string]bool{}
	for _, r := range l.Roles {
		if !ldapDN.MatchString(r.Group) {
			ps.add(where, "group %q is not a distinguished name, such as cn=vpn-admins,ou=groups,dc=example,dc=com", r.Group)
		}
		if groups[lower(r.Group)] {
			ps.add(where, "group %s has two roles", r.Group)
		}
		groups[lower(r.Group)] = true
		ok := false
		for _, known := range AdminRoles {
			ok = ok || r.Role == known
		}
		if !ok {
			ps.add(where, "group %s: the role must be one of %s", r.Group, strings.Join(AdminRoles, ", "))
		}
	}
	if len(l.Roles) > 64 {
		ps.add(where, "the maximum is 64 groups")
	}
	if l.Enabled {
		if len(l.Servers) == 0 {
			ps.add(where, "it is enabled, but it has no server. Add a server or disable it")
		}
		if l.BaseDN == "" {
			ps.add(where, "it is enabled, but it has no base for the search")
		}
		if len(l.Roles) == 0 {
			ps.add(where, "it is enabled, but no group gives a role. Thus no account of the directory can log in. Add a group or disable it")
		}
	}
}

// LDAPRoleOf gives the role of an admin who is in the given groups: the
// highest one a group of theirs gives, "" when none does. Distinguished
// names are compared without regard to case and to spaces after commas.
func (l *LDAP) LDAPRoleOf(groups []string) string {
	in := map[string]bool{}
	for _, g := range groups {
		in[canonDN(g)] = true
	}
	best := -1
	for _, r := range l.Roles {
		if !in[canonDN(r.Group)] {
			continue
		}
		for i, known := range AdminRoles {
			if r.Role == known && (best < 0 || i < best) {
				best = i
			}
		}
	}
	if best < 0 {
		return ""
	}
	return AdminRoles[best]
}

func canonDN(dn string) string {
	parts := strings.Split(dn, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return strings.ToLower(strings.Join(parts, ","))
}

// RADIUS is a RADIUS server that knows admins (D281): the password goes
// to it as PAP in an Access-Request, protected by the shared secret, and
// its Access-Accept says, in an attribute, what the admin is. Every
// request carries a Message-Authenticator and every answer must. Classic
// RADIUS over UDP depends on MD5: it is not available in FIPS mode.
type RADIUS struct {
	Enabled bool `yaml:"enabled,omitempty"`
	// Servers are tried in order: a host name or an address, with a port
	// when it is not 1812.
	Servers []string `yaml:"servers,omitempty"`
	Secret  string   `yaml:"secret,omitempty"`
	// RoleAttribute is the attribute of the Access-Accept whose value
	// gives the role: filter-id (the default) or class.
	RoleAttribute string `yaml:"role_attribute,omitempty"`
	// NoSecondFactor leaves out the gateway's own second factor, for a
	// server that asks one itself.
	NoSecondFactor bool `yaml:"no_second_factor,omitempty"`
	// Roles maps values of the attribute to roles. An admin with several
	// gets the highest; one with none has no access.
	Roles []RADIUSRole `yaml:"roles,omitempty"`
}

// RADIUSRole gives the admins with one value of the attribute a role.
type RADIUSRole struct {
	Value string `yaml:"value"`
	Role  string `yaml:"role"`
}

// The attributes a role can come in.
const (
	RADIUSFilterID = "filter-id"
	RADIUSClass    = "class"
)

// RoleAttributeOf returns the attribute, the default written out.
func (r *RADIUS) RoleAttributeOf() string {
	if r.RoleAttribute == "" {
		return RADIUSFilterID
	}
	return r.RoleAttribute
}

// RADIUSOn returns the server settings when admins are asked of RADIUS.
func (c *Config) RADIUSOn() *RADIUS {
	if c.AdminAuth == nil || c.AdminAuth.RADIUS == nil || !c.AdminAuth.RADIUS.Enabled {
		return nil
	}
	return c.AdminAuth.RADIUS
}

// Address returns host and port of one server as it is asked.
func (r *RADIUS) Address(server string) string {
	if h, p, err := net.SplitHostPort(server); err == nil {
		return net.JoinHostPort(h, p)
	}
	return net.JoinHostPort(server, "1812")
}

// RoleOf gives the role of an admin whose Access-Accept had these values
// of the attribute: the highest one a value gives, "" when none does.
func (r *RADIUS) RoleOf(values []string) string {
	has := map[string]bool{}
	for _, v := range values {
		has[v] = true
	}
	best := -1
	for _, m := range r.Roles {
		if !has[m.Value] {
			continue
		}
		for i, known := range AdminRoles {
			if m.Role == known && (best < 0 || i < best) {
				best = i
			}
		}
	}
	if best < 0 {
		return ""
	}
	return AdminRoles[best]
}

// A shared secret and a value of the role attribute: what can be typed,
// without what a file or a log could not hold.
var (
	radiusSecret = regexp.MustCompile(`^[!-~]{8,128}$`)
	radiusValue  = regexp.MustCompile(`^[!-~]([ -~]{0,126}[!-~])?$`)
)

func (c *Config) validateRADIUS(ps *problems) {
	if c.AdminAuth == nil || c.AdminAuth.RADIUS == nil {
		return
	}
	r := c.AdminAuth.RADIUS
	const where = "RADIUS authentication"
	if len(r.Servers) > 4 {
		ps.add(where, "the maximum is 4 servers")
	}
	seen := map[string]bool{}
	for _, s := range r.Servers {
		if !ldapServerOK(s) {
			ps.add(where, "server %q is not a host name or an address. If the port is not 1812, put it after a colon. Put an IPv6 address with a port in brackets", s)
		}
		if seen[lower(s)] {
			ps.add(where, "server %s is given two times", s)
		}
		seen[lower(s)] = true
	}
	if r.Secret != "" && r.Secret != Redacted && !radiusSecret.MatchString(r.Secret) {
		ps.add(where, "the shared secret must have 8 to 128 characters and no spaces")
	}
	if a := r.RoleAttributeOf(); a != RADIUSFilterID && a != RADIUSClass {
		ps.add(where, "the role attribute must be filter-id or class")
	}
	values := map[string]bool{}
	for _, m := range r.Roles {
		if !radiusValue.MatchString(m.Value) {
			ps.add(where, "value %q of the role attribute: it can have up to 128 characters. It must not start or end with a space", m.Value)
		}
		if values[m.Value] {
			ps.add(where, "value %s has two roles", m.Value)
		}
		values[m.Value] = true
		ok := false
		for _, known := range AdminRoles {
			ok = ok || m.Role == known
		}
		if !ok {
			ps.add(where, "value %s: the role must be one of %s", m.Value, strings.Join(AdminRoles, ", "))
		}
	}
	if len(r.Roles) > 64 {
		ps.add(where, "the maximum is 64 values")
	}
	if r.Enabled {
		if len(r.Servers) == 0 {
			ps.add(where, "it is enabled, but it has no server. Add a server or disable it")
		}
		if r.Secret == "" {
			ps.add(where, "it is enabled, but it has no shared secret")
		}
		if len(r.Roles) == 0 {
			ps.add(where, "it is enabled, but no value gives a role. Thus no account of the server can log in. Add a value or disable it")
		}
	}
}

// TACACS is a TACACS+ server that knows admins (RFC 8907, D299). The
// password goes to it in an authentication START of type PAP; an
// authorization REQUEST for the service then gets the attributes that
// give the role. With accounting on, the server is also told of every
// admin's login, logout and commit. The body of each packet is hidden
// with the shared key through MD5, so TACACS+ is not available in FIPS
// mode, as classic RADIUS is not.
type TACACS struct {
	Enabled bool `yaml:"enabled,omitempty"`
	// Servers are tried in order: a host name or an address, with a port
	// when it is not 49.
	Servers []string `yaml:"servers,omitempty"`
	Secret  string   `yaml:"secret,omitempty"`
	// Service is what authorization is asked for: shell (the default).
	Service string `yaml:"service,omitempty"`
	// RoleAttribute is the attribute of the authorization reply whose
	// value gives the role: priv-lvl (the default), or any other the
	// server sends.
	RoleAttribute string `yaml:"role_attribute,omitempty"`
	// NoSecondFactor leaves out the gateway's own second factor, for a
	// server that asks one itself.
	NoSecondFactor bool `yaml:"no_second_factor,omitempty"`
	// Accounting tells the servers of every admin's login, logout and
	// commit, whoever knows the admin.
	Accounting bool `yaml:"accounting,omitempty"`
	// Roles maps values of the attribute to roles, as for RADIUS.
	Roles []RADIUSRole `yaml:"roles,omitempty"`
}

// The defaults of TACACS+.
const (
	TACACSService       = "shell"
	TACACSRoleAttribute = "priv-lvl"
)

// ServiceOf and RoleAttributeOf return the settings, the defaults written out.
func (t *TACACS) ServiceOf() string {
	if t.Service == "" {
		return TACACSService
	}
	return t.Service
}
func (t *TACACS) RoleAttributeOf() string {
	if t.RoleAttribute == "" {
		return TACACSRoleAttribute
	}
	return t.RoleAttribute
}

// TACACSOn returns the server settings when admins are asked of TACACS+.
func (c *Config) TACACSOn() *TACACS {
	if c.AdminAuth == nil || c.AdminAuth.TACACS == nil || !c.AdminAuth.TACACS.Enabled {
		return nil
	}
	return c.AdminAuth.TACACS
}

// Address returns host and port of one server as it is asked.
func (t *TACACS) Address(server string) string {
	if h, p, err := net.SplitHostPort(server); err == nil {
		return net.JoinHostPort(h, p)
	}
	return net.JoinHostPort(server, "49")
}

// RoleOf gives the role for the values of the role attribute.
func (t *TACACS) RoleOf(values []string) string {
	r := RADIUS{Roles: t.Roles}
	return r.RoleOf(values)
}

// A service and an attribute name: what RFC 8907 §8.2 allows in a name,
// without the separators = and *.
var tacacsName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)

func (c *Config) validateTACACS(ps *problems) {
	if c.AdminAuth == nil || c.AdminAuth.TACACS == nil {
		return
	}
	t := c.AdminAuth.TACACS
	const where = "TACACS+ authentication"
	if len(t.Servers) > 4 {
		ps.add(where, "the maximum is 4 servers")
	}
	seen := map[string]bool{}
	for _, s := range t.Servers {
		if !ldapServerOK(s) {
			ps.add(where, "server %q is not a host name or an address. If the port is not 49, put it after a colon. Put an IPv6 address with a port in brackets", s)
		}
		if seen[lower(s)] {
			ps.add(where, "server %s is given two times", s)
		}
		seen[lower(s)] = true
	}
	if t.Secret != "" && t.Secret != Redacted && !radiusSecret.MatchString(t.Secret) {
		ps.add(where, "the shared key must have 8 to 128 characters and no spaces")
	}
	if !tacacsName.MatchString(t.ServiceOf()) {
		ps.add(where, "the service must be a name, such as shell. It can have letters, digits and . _ : -")
	}
	if !tacacsName.MatchString(t.RoleAttributeOf()) {
		ps.add(where, "the role attribute must be a name, such as priv-lvl. It can have letters, digits and . _ : -")
	}
	values := map[string]bool{}
	for _, m := range t.Roles {
		if !radiusValue.MatchString(m.Value) {
			ps.add(where, "value %q of the role attribute: it can have up to 128 characters. It must not start or end with a space", m.Value)
		}
		if values[m.Value] {
			ps.add(where, "value %s has two roles", m.Value)
		}
		values[m.Value] = true
		ok := false
		for _, known := range AdminRoles {
			ok = ok || m.Role == known
		}
		if !ok {
			ps.add(where, "value %s: the role must be one of %s", m.Value, strings.Join(AdminRoles, ", "))
		}
	}
	if len(t.Roles) > 64 {
		ps.add(where, "the maximum is 64 values")
	}
	if t.Enabled {
		if len(t.Servers) == 0 {
			ps.add(where, "it is enabled, but it has no server. Add a server or disable it")
		}
		if t.Secret == "" {
			ps.add(where, "it is enabled, but it has no shared key")
		}
		if len(t.Roles) == 0 {
			ps.add(where, "it is enabled, but no value gives a role. Thus no account of the server can log in. Add a value or disable it")
		}
	}
}
