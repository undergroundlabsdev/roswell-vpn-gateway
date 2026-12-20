// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package ldapauth

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// server is a directory with one entry, over a pipe: it answers a search by
// the login attribute with the attributes that were asked for, and a bind
// with the right password.
type server struct {
	login, dn, password string
	attrs               map[string][]string
	binds, searches     int
}

func (s *server) serve(c net.Conn) {
	defer c.Close()
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, op := p.Children[0].Value.(int64), p.Children[1]
		send := func(op *ber.Packet) {
			m := ber.NewSequence("")
			m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
			m.AppendChild(op)
			_, _ = c.Write(m.Bytes())
		}
		result := func(tag ber.Tag, code int64) {
			r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
			r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
			r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			send(r)
		}
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			s.binds++
			code := int64(ldap.LDAPResultInvalidCredentials)
			if op.Children[1].Value.(string) == s.dn && op.Children[2].Data.String() == s.password {
				code = 0
			}
			result(ldap.ApplicationBindResponse, code)
		case ldap.ApplicationSearchRequest:
			s.searches++
			filter, _ := ldap.DecompileFilter(op.Children[6])
			if filter == "("+s.login+")" {
				e := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
				e.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s.dn, ""))
				list := ber.NewSequence("")
				for _, want := range op.Children[7].Children {
					for name, values := range s.attrs {
						if !strings.EqualFold(want.Value.(string), name) {
							continue
						}
						a, set := ber.NewSequence(""), ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
						a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
						for _, v := range values {
							set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
						}
						a.AppendChild(set)
						list.AppendChild(a)
					}
				}
				e.AppendChild(list)
				send(e)
			}
			result(ldap.ApplicationSearchResultDone, 0)
		default:
			return
		}
	}
}

func (s *server) ask(t *testing.T, name, password string, prove bool) (Result, string, error) {
	t.Helper()
	ours, theirs := net.Pipe()
	go s.serve(theirs)
	conn := ldap.NewConn(ours, false)
	conn.Start()
	defer conn.Close()
	return ask(conn, Settings{BaseDN: "dc=lab,dc=test", LoginAttribute: "uid", Timeout: 5 * time.Second}, name, password, prove)
}

func dora(attrs map[string][]string) *server {
	all := map[string][]string{"uid": {"dora"}, "memberOf": {"cn=vpn-admins,dc=lab,dc=test"}}
	for k, v := range attrs {
		all[k] = v
	}
	return &server{login: "uid=dora", dn: "uid=dora,ou=people,dc=lab,dc=test", password: "pw", attrs: all}
}

// F13 (D361): an account that the directory has disabled, locked or let
// expire is refused at a login and when the gateway looks whether an admin
// who is logged in still is one, in each directory's own attributes. A
// lock that has run out, and attributes that are not there or make no
// sense, lock nobody out.
func TestAnAccountThatMayNotBeUsed(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return at }
	t.Cleanup(func() { now = time.Now })
	const both, later, never = "both", "look", "never" // refused at: login and look, the look alone, neither
	for _, c := range []struct {
		what, attribute, value, refused string
	}{
		{"nothing said", "cn", "Dora", never},
		{"AD, normal", "userAccountControl", "512", never},
		{"AD, disabled", "userAccountControl", "514", both},
		{"AD, disabled, password never expires", "userAccountControl", "66050", both},
		{"AD, never expires", "accountExpires", "9223372036854775807", never},
		{"AD, never expires, the other way", "accountExpires", "0", never},
		{"AD, expired", "accountExpires", "133500000000000000", both},
		{"AD, expires later", "accountExpires", "150000000000000000", never},
		{"AD, locked now", "msDS-User-Account-Control-Computed", "16", both},
		{"AD, password expired only", "msDS-User-Account-Control-Computed", "8388608", never},
		{"AD, was locked at some time", "lockoutTime", "134107416000000000", later},
		{"AD, not locked", "lockoutTime", "0", never},
		{"ppolicy, locked until unlocked", "pwdAccountLockedTime", "000001010000Z", both},
		{"ppolicy, was locked at some time", "pwdAccountLockedTime", "20261220113000Z", later},
		{"ppolicy, ended", "pwdEndTime", "20261219000000Z", both},
		{"ppolicy, ends later", "pwdEndTime", "20271219000000Z", never},
		{"389, inactivated", "nsAccountLock", "TRUE", both},
		{"389, active", "nsAccountLock", "false", never},
		{"389, locked for a while", "accountUnlockTime", "20261220123000Z", both},
		{"389, locked until unlocked", "accountUnlockTime", "19700101000000Z", both},
		{"389, the lock ran out", "accountUnlockTime", "20261220113000Z", never},
		{"IPA, expired", "krbPrincipalExpiration", "20261201000000Z", both},
		{"IPA, expires later", "krbPrincipalExpiration", "20271201000000Z", never},
		{"nonsense", "userAccountControl", "yes", never},
		{"nonsense in a time", "pwdEndTime", "soon", never},
	} {
		s := dora(map[string][]string{c.attribute: {c.value}})
		for _, prove := range []bool{true, false} {
			want := c.refused == both || c.refused == later && !prove
			res, why, err := s.ask(t, "dora", "pw", prove)
			if got := errors.Is(err, ErrCredentials); got != want || err != nil && !got {
				t.Errorf("%s (%s: %s), login %v: refused %v (%s, %v), not %v", c.what, c.attribute, c.value, prove, got, why, err, want)
			}
			if err == nil && len(res.Groups) != 1 {
				t.Errorf("%s: groups %v", c.what, res.Groups)
			}
		}
	}
	// The bind still decides at a login.
	if _, _, err := dora(nil).ask(t, "dora", "wrong", true); !errors.Is(err, ErrCredentials) {
		t.Errorf("a wrong password: %v", err)
	}
}

// A name nobody has takes the steps a wrong password takes (F7, D361), and
// nothing of the entry made up for it comes back.
func TestANameNobodyHasTakesTheSameSteps(t *testing.T) {
	for _, name := range []string{"dora", "nobody"} {
		s := dora(nil)
		res, why, err := s.ask(t, name, "wrong", true)
		if !errors.Is(err, ErrCredentials) || s.binds != 1 || s.searches != 2 {
			t.Errorf("%s: %v (%s), %d binds, %d searches", name, err, why, s.binds, s.searches)
		}
		if name == "nobody" && (res.DN != "" || res.ID != "") {
			t.Errorf("%+v", res)
		}
	}
}

// The entry's unique ID, in each directory's attribute, and all its names
// (F30, D361).
func TestWhoTheEntryIs(t *testing.T) {
	for want, attrs := range map[string]map[string][]string{
		"": {}, "entryUUID=0b1c": {"entryUUID": {"0B1C"}}, "nsUniqueId=aa-bb": {"nsUniqueId": {"aa-bb"}},
		"objectGUID=00ff80": {"objectGUID": {"\x00\xff\x80"}},
	} {
		attrs["uid"] = []string{"dora", "dora.m"}
		res, _, err := dora(attrs).ask(t, "dora", "pw", true)
		if err != nil || res.ID != want || strings.Join(res.Names, " ") != "dora dora.m" {
			t.Errorf("%+v %v, not %q", res, err, want)
		}
	}
}
