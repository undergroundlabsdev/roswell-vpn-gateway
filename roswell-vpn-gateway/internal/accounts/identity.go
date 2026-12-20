// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package accounts

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Who an admin of a server outside the gateway is (D361). The gateway's
// second factor is kept with the account, and the account used to belong to
// the name that was typed: a person whom the server knows by two names
// could set up a second factor for each, and so could whoever had that
// person's password. The account belongs to the identity the server
// confirmed instead.
//
// A directory gives one: the entry's unique ID, which it never gives to
// another, and its distinguished name. RADIUS and TACACS+ give none; there
// a name and the same name with a domain count as one until a superuser
// says otherwise.
//
// What an account is bound to is kept where an account of the gateway's
// own has its password: such an account has none. It needs no new column
// and no new field, so the members of a cluster exchange it whatever
// release each has (a member of 1.11 refuses accounts with a field it does
// not know), and it goes into a gateway bundle.

// Identity is what a server outside the gateway said about who an admin is.
type Identity struct {
	ID string // the entry's unique ID, "" when the directory gives none
	DN string // its distinguished name; "" for RADIUS and TACACS+
	// Names are the entry's values of the login attribute.
	Names []string
}

// boundIterations marks, in the place of the count of iterations, an
// account that is bound: no password is stored with it, and checking one
// against such an account takes the time any other takes.
const boundIterations = Iterations + 1

// mac is half of what is kept: the keyed hash of one part of an identity.
// The salt is the account's own and the same on both members of a cluster,
// so that both, binding the account by themselves, write the same.
func mac(salt []byte, kind, value string) []byte {
	if value == "" {
		return make([]byte, sha256.Size)
	}
	h := hmac.New(sha256.New, salt)
	h.Write([]byte("roswell external identity\x00" + kind + "\x00" + value))
	return h.Sum(nil)
}

func (id Identity) empty() bool { return id.ID == "" && id.DN == "" }

func canonicalDN(dn string) string {
	parts := strings.Split(dn, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return strings.ToLower(strings.Join(parts, ","))
}

func (id Identity) hash(salt []byte) []byte {
	return append(mac(salt, "id", id.ID), mac(salt, "dn", canonicalDN(id.DN))...)
}

func (r *row) bound() bool {
	return r.Source != "" && r.iter == boundIterations && len(r.hash) == 2*sha256.Size
}

// is reports whether a bound account is that identity's: by the unique ID
// when both have one (an entry may be renamed or moved, and a new entry may
// get an old one's name), by the distinguished name otherwise.
func (r *row) is(id Identity) bool {
	if !r.bound() || id.empty() {
		return false
	}
	h := id.hash(r.salt)
	none := make([]byte, sha256.Size)
	if id.ID != "" && !bytes.Equal(r.hash[:sha256.Size], none) {
		return hmac.Equal(r.hash[:sha256.Size], h[:sha256.Size])
	}
	return id.DN != "" && hmac.Equal(r.hash[sha256.Size:], h[sha256.Size:])
}

// Errors of AccountFor. The person at the login page is told none of them;
// the log is.
var (
	// ErrOtherIdentity: the name's account belongs to another entry.
	ErrOtherIdentity = errors.New("the gateway's account of that name is bound to another entry of the directory; if this is the same admin, reset the account's second factor or delete the account")
)

// ErrAlias: no account has the name, but one has it spelled differently.
type ErrAlias struct{ Name, Known string }

func (e *ErrAlias) Error() string {
	return fmt.Sprintf("the gateway has an account %s, and whether %s is somebody else cannot be told: log in as %s, or let a superuser allow the name (\"vgw admin allow %s\")", e.Known, e.Name, e.Known, e.Name)
}

func (s *Store) externals() ([]*row, error) {
	list, err := s.List()
	if err != nil {
		return nil, err
	}
	var out []*row
	for _, a := range list {
		if a.Source == "" {
			continue
		}
		r, err := s.get(a.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// KnownAs returns the account that is bound to an identity, "" when none is.
func (s *Store) KnownAs(id Identity) string {
	if id.empty() {
		return ""
	}
	list, err := s.externals()
	if err != nil {
		return ""
	}
	for _, r := range list {
		if r.is(id) {
			return r.Name
		}
	}
	return ""
}

// Is reports whether the account may be used by that identity: it is bound
// to it, or to none yet.
func (s *Store) Is(name string, id Identity) bool {
	r, err := s.get(name)
	return err == nil && (id.empty() || !r.bound() || r.is(id))
}

func baseName(name string) string {
	base, _, _ := strings.Cut(name, "@")
	return base
}

// AccountFor names the account of an admin whom a server outside the
// gateway has just accepted as name: the one bound to the identity,
// whatever its name; the name's own; one of an earlier release, not bound
// yet, whose name the same entry has too; or, with none of them, name
// itself, for a new account. enrols says that the gateway asks a second
// factor, which a new account would set up.
func (s *Store) AccountFor(name string, id Identity, enrols bool) (string, error) {
	if known := s.KnownAs(id); known != "" {
		return known, nil
	}
	own, err := s.get(name)
	switch {
	case err == nil && own.Source == "":
		return name, nil // External refuses it
	case err == nil && own.bound() && !id.empty():
		return "", ErrOtherIdentity
	case err == nil:
		return name, nil
	case !errors.Is(err, ErrNotFound):
		return "", err
	}
	list, err := s.externals()
	if err != nil {
		return "", err
	}
	for _, r := range list {
		for _, n := range id.Names {
			if !r.bound() && r.Source == SourceLDAP && r.Name == strings.ToLower(strings.TrimSpace(n)) {
				return r.Name, nil
			}
		}
	}
	if !enrols {
		return name, nil
	}
	for _, r := range list {
		// A directory tells its own entries apart.
		if baseName(r.Name) == baseName(name) && (id.empty() || r.Source != SourceLDAP) {
			return "", &ErrAlias{Name: name, Known: r.Name}
		}
	}
	return name, nil
}

// Bind ties an account of an admin outside the gateway to the identity its
// server confirmed.
func (s *Store) Bind(name string, id Identity) error {
	if id.empty() {
		return nil
	}
	r, err := s.get(name)
	if err != nil {
		return err
	}
	if r.Source == "" {
		return ErrExists
	}
	h := id.hash(r.salt)
	if r.bound() && bytes.Equal(h, r.hash) {
		return nil
	}
	// A directory that no longer gives the unique ID does not take it away.
	if r.bound() && id.ID == "" {
		copy(h[:sha256.Size], r.hash[:sha256.Size])
	}
	_, err = s.db.Exec(`UPDATE accounts SET hash=?, iterations=? WHERE name=? AND source<>''`, h, boundIterations, name)
	return err
}

// namesSchema: the name by which the directory last let the admin of an
// account in, which is not the account's once the entry is renamed (D364),
// and when that was. born is as in keySchema.
const namesSchema = `CREATE TABLE IF NOT EXISTS login_names (name TEXT PRIMARY KEY, asked TEXT NOT NULL, at INTEGER NOT NULL, born INTEGER NOT NULL)`

// LoginName is the name to ask a server outside the gateway about the admin
// of an account: that of the last login.
func (s *Store) LoginName(name string) string {
	var asked string
	if err := s.db.QueryRow(`SELECT asked FROM login_names WHERE name=?`, name).Scan(&asked); err != nil {
		return name
	}
	return asked
}

// LoggedInAs returns the account whose admin logged in with a name last, ""
// when none did.
func (s *Store) LoggedInAs(asked string) (name string) {
	_ = s.db.QueryRow(`SELECT name FROM login_names WHERE asked=? ORDER BY at DESC`, asked).Scan(&name)
	return name
}

// SetLoginName records the name a login of an account's admin was accepted
// with, here or on the other member of the cluster, and when; the latest
// stays.
func (s *Store) SetLoginName(name, asked string, at time.Time) error {
	if !reExternal.MatchString(asked) || at.After(s.Now().Add(time.Minute)) {
		return nil
	}
	_, err := s.db.Exec(`INSERT INTO login_names (name, asked, at, born) SELECT name, ?, ?, created FROM accounts WHERE name=? AND source<>''
		ON CONFLICT (name) DO UPDATE SET asked=excluded.asked, at=excluded.at, born=excluded.born WHERE excluded.at>=at OR at>?`, asked, at.Unix(), name, s.Now().Add(time.Minute).Unix())
	return err
}

// LoginNamesSince are the names recorded since a moment, by account.
func (s *Store) LoginNamesSince(since time.Time) (map[string]LoginName, error) {
	rows, err := s.db.Query(`SELECT name, asked, at FROM login_names WHERE at>=?`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]LoginName{}
	for rows.Next() {
		var name string
		var n LoginName
		var at int64
		if err := rows.Scan(&name, &n.Asked, &at); err != nil {
			return nil, err
		}
		n.At = time.Unix(at, 0)
		out[name] = n
	}
	return out, rows.Err()
}

// LoginName is a name a login was accepted with, and when.
type LoginName struct {
	Asked string
	At    time.Time
}

// Allow makes the account of an admin outside the gateway before the first
// login: a superuser says that the name is somebody of its own (ErrAlias).
// The first login gives it its role and sets its second factor up.
func (s *Store) Allow(name, source string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if _, err := s.get(name); err == nil {
		return ErrExists
	}
	_, err := s.External(name, RoleReadOnly, source)
	return err
}

// nobody's password: random bytes nothing was derived from.
func noPassword() (salt, hash []byte, err error) {
	salt, hash = make([]byte, saltBytes), make([]byte, keyBytes)
	if _, err = rand.Read(salt); err == nil {
		_, err = rand.Read(hash)
	}
	return salt, hash, err
}
