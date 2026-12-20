// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package ldapauth

import (
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Whether an entry may be used now (D361). A directory refuses a disabled,
// locked or expired account when it binds, and says so in an attribute to
// whoever looks it up: Active Directory, OpenLDAP with its password policy
// (ppolicy), and 389 Directory Server with FreeIPA each in their own. They
// are operational attributes for the most part, given only when asked for
// by name. One that is not there, that the search account may not read, or
// that holds something else than it should, says nothing: nobody is locked
// out for it, and the bind still decides at a login.
var stateAttributes = []string{
	// Active Directory.
	"userAccountControl", "msDS-User-Account-Control-Computed", "accountExpires", "lockoutTime",
	// OpenLDAP, ppolicy.
	"pwdAccountLockedTime", "pwdEndTime",
	// 389 Directory Server, FreeIPA.
	"nsAccountLock", "accountUnlockTime", "krbPrincipalExpiration",
}

var now = time.Now

const (
	adDisabled = 0x0002
	adLockout  = 0x0010
	// adNever: accountExpires of an account that does not expire; 0 is
	// the other way to say it.
	adNever = 1<<63 - 1
)

// unusable says why an entry may not be used, or "".
//
// A lock that has run out stays in lockoutTime and pwdAccountLockedTime
// until the next bind that succeeds, so before a bind they do not count:
// the directory itself refuses the bind while the lock holds. Looked up
// without one, for an admin who is logged in, a lock there was set after
// that admin's bind, which had cleared it.
func unusable(e *ldap.Entry, now time.Time, bind bool) string {
	number := func(name string) int64 {
		n, err := strconv.ParseInt(e.GetAttributeValue(name), 10, 64)
		if err != nil {
			return 0
		}
		return n
	}
	at := func(name string) (time.Time, bool) { return generalizedTime(e.GetAttributeValue(name)) }

	if number("userAccountControl")&adDisabled != 0 || strings.EqualFold(e.GetAttributeValue("nsAccountLock"), "true") {
		return "is disabled"
	}
	if t := number("accountExpires"); t > 0 && t != adNever && !now.Before(fileTime(t)) {
		return "expired on " + fileTime(t).UTC().Format("2006-01-02")
	}
	for _, name := range []string{"pwdEndTime", "krbPrincipalExpiration"} {
		if t, ok := at(name); ok && !now.Before(t) {
			return "expired on " + t.UTC().Format("2006-01-02")
		}
	}
	// What Active Directory computes takes the length of a lock into
	// account.
	if number("msDS-User-Account-Control-Computed")&adLockout != 0 {
		return "is locked"
	}
	if t, ok := at("accountUnlockTime"); ok && (now.Before(t) || t.Unix() == 0) {
		return "is locked" // the beginning of 1970: until an administrator unlocks it
	}
	if v := e.GetAttributeValue("pwdAccountLockedTime"); strings.HasPrefix(v, "000001010000") {
		return "is locked" // the year 0: until an administrator unlocks it
	} else if _, ok := generalizedTime(v); ok && !bind {
		return "is locked"
	}
	if !bind && number("lockoutTime") > 0 && e.GetAttributeValue("msDS-User-Account-Control-Computed") == "" {
		return "is locked"
	}
	return ""
}

// fileTime is a time as Active Directory has it: units of 100 nanoseconds
// since 1601.
func fileTime(t int64) time.Time {
	const toUnix = 11644473600
	return time.Unix(t/10_000_000-toUnix, 0)
}

// generalizedTime reads the LDAP syntax of a time (RFC 4517 §3.3.13) in
// UTC, the form directories write it in: 20261220093000Z, with a fraction
// or without the seconds too.
func generalizedTime(v string) (time.Time, bool) {
	v, ok := strings.CutSuffix(v, "Z")
	if !ok {
		return time.Time{}, false
	}
	v, _, _ = strings.Cut(v, ".")
	for _, layout := range []string{"20060102150405", "200601021504", "2006010215"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
