// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package ldapauth asks a directory whether a name and a password are an
// admin's, and which groups that admin is in (SPEC §9, D279). An LDAP
// server or Active Directory through LDAP; always over TLS with the
// server's certificate verified.
//
// The way of it is the usual one: search for the entry whose login
// attribute is the name, with the account the gateway was given for that;
// read its groups; then bind as the entry with the password. A password is
// used for that bind and kept nowhere.
package ldapauth

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Settings say where the directory is and how it is searched.
type Settings struct {
	// Servers as they are dialled (host:port), and the name each
	// certificate must be for.
	Servers []Server
	// StartTLS: a plain connection that is upgraded before anything is
	// said on it. Otherwise TLS from the first byte (LDAPS).
	StartTLS bool
	// CA is the certificate authority that signed the servers'
	// certificates, in PEM; empty: the operating system's.
	CA                   []byte
	BindDN, BindPassword string
	BaseDN               string
	LoginAttribute       string
	// NestedGroups: also the groups the admin is in through other groups,
	// asked with Active Directory's rule for it.
	NestedGroups bool
	// Timeout bounds every step with one server.
	Timeout time.Duration
}

// Server is one server of the directory.
type Server struct {
	Address string // host:port
	Name    string // what its certificate must be for
}

// Result is what the directory said about an admin.
type Result struct {
	DN string
	// ID is the entry's unique ID, which the directory never gives to
	// another entry ("" when it gives none), and Names its values of the
	// login attribute (D361).
	ID     string
	Names  []string
	Groups []string // distinguished names, sorted
	Server string   // the server that answered
}

// ErrCredentials: the directory answered, and the name and password are
// not an admin's: no such entry, more than one, or a wrong password. Which
// of them is for the log, never for the person at the login page.
var ErrCredentials = errors.New("the directory does not accept this name with this password")

// Unreachable is a directory that could not be asked: no server answered,
// or the gateway's own account was refused.
type Unreachable struct{ Detail string }

func (u *Unreachable) Error() string { return u.Detail }

const maxGroups = 1000

// Check asks the directory. password "" only looks the admin up and reads
// the groups, without proving anything: for the settings page's test.
// A password is never sent as an empty one: a bind with a name and no
// password succeeds on many servers without proving anything.
func Check(s Settings, name, password string, prove bool) (Result, string, error) {
	if prove && password == "" {
		return Result{}, "the password is empty", ErrCredentials
	}
	if s.Timeout <= 0 {
		s.Timeout = 8 * time.Second
	}
	var pool *x509.CertPool
	if len(s.CA) > 0 {
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(s.CA) {
			return Result{}, "", &Unreachable{"the trusted CA for the directory does not contain a certificate"}
		}
	}
	var last error
	for _, srv := range s.Servers {
		conn, err := dial(s, srv, pool)
		if err != nil {
			last = fmt.Errorf("%s: %w", srv.Address, err)
			continue
		}
		res, why, err := ask(conn, s, name, password, prove)
		conn.Close()
		res.Server = srv.Address
		var un *Unreachable
		if errors.As(err, &un) {
			// This server cannot be asked; the next one may.
			last = fmt.Errorf("%s: %s", srv.Address, un.Detail)
			continue
		}
		return res, why, err
	}
	if last == nil {
		last = errors.New("no server is configured")
	}
	return Result{}, "", &Unreachable{last.Error()}
}

func dial(s Settings, srv Server, pool *x509.CertPool) (*ldap.Conn, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: srv.Name, RootCAs: pool}
	d := &net.Dialer{Timeout: s.Timeout}
	if !s.StartTLS {
		conn, err := ldap.DialURL("ldaps://"+srv.Address, ldap.DialWithDialer(d), ldap.DialWithTLSConfig(cfg))
		if err != nil {
			return nil, err
		}
		conn.SetTimeout(s.Timeout)
		return conn, nil
	}
	conn, err := ldap.DialURL("ldap://"+srv.Address, ldap.DialWithDialer(d))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(s.Timeout)
	// Nothing is said before the connection is protected.
	if err := conn.StartTLS(cfg); err != nil {
		conn.Close()
		return nil, fmt.Errorf("StartTLS: %w", err)
	}
	return conn, nil
}

// idAttributes hold an entry's unique ID: RFC 4530 (OpenLDAP), Active
// Directory, 389 Directory Server.
var idAttributes = []string{"entryUUID", "objectGUID", "nsUniqueId"}

func uniqueID(e *ldap.Entry) string {
	for _, name := range idAttributes {
		for _, a := range e.Attributes {
			if strings.EqualFold(a.Name, name) && len(a.ByteValues) == 1 && len(a.ByteValues[0]) > 0 {
				if name == "objectGUID" { // 16 bytes, not text
					return name + "=" + hex.EncodeToString(a.ByteValues[0])
				}
				return name + "=" + strings.ToLower(string(a.ByteValues[0]))
			}
		}
	}
	return ""
}

// ask is one conversation with one server. The second result says in
// words why a name was not accepted, for the log.
func ask(conn *ldap.Conn, s Settings, name, password string, prove bool) (Result, string, error) {
	if s.BindDN != "" {
		if err := conn.Bind(s.BindDN, s.BindPassword); err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
				return Result{}, "", &Unreachable{"the directory refused the search account of the gateway (" + s.BindDN + "). Make sure that its distinguished name and password are correct"}
			}
			return Result{}, "", &Unreachable{"the bind as " + s.BindDN + " failed: " + err.Error()}
		}
	}
	filter := "(" + s.LoginAttribute + "=" + ldap.EscapeFilter(name) + ")"
	found, err := conn.Search(ldap.NewSearchRequest(s.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(s.Timeout.Seconds()), false,
		filter, append(append([]string{"memberOf", s.LoginAttribute}, idAttributes...), stateAttributes...), nil))
	// A name that is nobody's is refused after the same steps as a wrong
	// password (D361): the groups of an entry that does not exist, and a
	// bind as it.
	var entry *ldap.Entry
	nobody := ""
	switch {
	case err != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded):
		nobody = "more than one entry has " + filter
	case err != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		return Result{}, "", &Unreachable{"the base " + s.BaseDN + " does not exist in the directory"}
	case err != nil:
		return Result{}, "", &Unreachable{"the search below " + s.BaseDN + " failed: " + err.Error()}
	case len(found.Entries) == 0:
		nobody = "no entry has " + filter + " below " + s.BaseDN
	case len(found.Entries) > 1:
		nobody = "more than one entry has " + filter
	default:
		entry = found.Entries[0]
	}
	unknown := nobody != ""
	if unknown {
		if !prove {
			return Result{}, nobody, ErrCredentials
		}
		entry = ldap.NewEntry("cn=roswell-no-such-admin,"+s.BaseDN, nil)
		password = "no password of anybody"
	}
	res := Result{DN: entry.DN, ID: uniqueID(entry), Names: entry.GetEqualFoldAttributeValues(s.LoginAttribute)}
	// An entry that may not be used keeps its groups: without this, only
	// a bind would tell, and a look at who is still an admin makes none.
	if why := unusable(entry, now(), prove); why != "" {
		if why = "the directory says that " + entry.DN + " " + why; !prove {
			return res, why, ErrCredentials
		}
		nobody = why
	}
	groups := map[string]bool{}
	for _, g := range entry.GetAttributeValues("memberOf") {
		groups[g] = true
	}
	// Groups that list their members, for directories whose entries do
	// not say what they are a member of.
	member := "(|(member=" + ldap.EscapeFilter(entry.DN) + ")(uniqueMember=" + ldap.EscapeFilter(entry.DN) + ")(memberUid=" + ldap.EscapeFilter(name) + "))"
	listed, err := conn.Search(ldap.NewSearchRequest(s.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, maxGroups, int(s.Timeout.Seconds()), true,
		member, []string{"1.1"}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return res, "", &Unreachable{"the search for the groups of " + entry.DN + " failed: " + err.Error()}
	}
	if listed != nil {
		for _, g := range listed.Entries {
			groups[g.DN] = true
		}
	}
	if s.NestedGroups {
		// LDAP_MATCHING_RULE_IN_CHAIN: every group the entry is a member
		// of, directly or through groups in groups.
		chain := "(member:1.2.840.113556.1.4.1941:=" + ldap.EscapeFilter(entry.DN) + ")"
		nested, err := conn.Search(ldap.NewSearchRequest(s.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, maxGroups, int(s.Timeout.Seconds()), true,
			chain, []string{"1.1"}, nil))
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return res, "", &Unreachable{"the search for nested groups was refused (" + strings.TrimSpace(err.Error()) + "). This is a rule of Active Directory. For a different directory, disable Nested Groups"}
		}
		if nested != nil {
			for _, g := range nested.Entries {
				groups[g.DN] = true
			}
		}
	}
	for g := range groups {
		res.Groups = append(res.Groups, g)
	}
	sort.Strings(res.Groups)
	if !prove {
		return res, "", nil
	}
	err = conn.Bind(entry.DN, password)
	if nobody != "" {
		if unknown {
			res = Result{}
		}
		return res, nobody, ErrCredentials
	}
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return res, "the password is wrong for " + entry.DN, ErrCredentials
		}
		// An account that is disabled, expired or locked in the directory
		// is refused with other codes: no login, and the reason in the log.
		return res, "the directory refused " + entry.DN + ": " + strings.TrimSpace(err.Error()), ErrCredentials
	}
	return res, "", nil
}
