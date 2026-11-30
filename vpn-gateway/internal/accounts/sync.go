// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package accounts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// What the two members of a cluster hold in common of an account (SPEC
// §8.2): who it is, its role, its password as stored and its second
// factor. What stays each member's own: the count of failed logins, a
// lockout, and which code of the second factor was used last.
type record struct {
	Name       string `json:"name"`
	Role       string `json:"role"`
	Salt       []byte `json:"salt"`
	Hash       []byte `json:"hash"`
	Iterations int    `json:"iterations"`
	Secret     []byte `json:"totp_secret,omitempty"`
	TOTPOK     bool   `json:"totp_ok,omitempty"`
	Created    int64  `json:"created"`
	// Theme is the colour theme the admin chose (D233); left out when
	// none, so that a member of before reads the rest as it did.
	Theme string `json:"theme,omitempty"`
	// MustChange travels with the password it is about (D253).
	MustChange bool `json:"must_change,omitempty"`
	// Source: who knows the admin, when it is not this store (D279).
	Source string `json:"source,omitempty"`
}

// MaxExport bounds the accounts that are sent or taken.
const (
	MaxExport   = 1 << 20
	maxAccounts = 1000
	maxIter     = 10_000_000
)

func (s *Store) records() ([]record, error) {
	rows, err := s.db.Query(`SELECT name, role, salt, hash, iterations, totp_secret, totp_ok, created, theme, must_change, source FROM accounts ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []record{}
	for rows.Next() {
		var r record
		var ok, must int
		if err := rows.Scan(&r.Name, &r.Role, &r.Salt, &r.Hash, &r.Iterations, &r.Secret, &ok, &r.Created, &r.Theme, &must, &r.Source); err != nil {
			return nil, err
		}
		r.TOTPOK, r.MustChange = ok == 1, must == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// Export returns every account as the other member takes it, always in
// the same bytes for the same accounts, and how many there are.
func (s *Store) Export() ([]byte, int, error) {
	recs, err := s.records()
	if err != nil {
		return nil, 0, err
	}
	b, err := json.Marshal(recs)
	return b, len(recs), err
}

// Import replaces the accounts by the other member's. It returns the
// names of the accounts that are gone or are no longer what they were,
// whose sessions must end. Nothing is changed when the set is refused: it
// must be well formed and must hold a superuser.
func (s *Store) Import(data []byte) (changed []string, err error) {
	if len(data) > MaxExport {
		return nil, errors.New("too large")
	}
	var recs []record
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&recs); err != nil {
		return nil, fmt.Errorf("not understood: %w", err)
	}
	// A member of an earlier release may still hold accounts of single
	// sign-on, which is gone (D299): they are left out.
	kept := recs[:0]
	for _, r := range recs {
		if r.Source != sourceRetired {
			kept = append(kept, r)
		}
	}
	recs = kept
	if len(recs) > maxAccounts {
		return nil, fmt.Errorf("%d accounts; at most %d", len(recs), maxAccounts)
	}
	seen, super := map[string]bool{}, false
	for _, r := range recs {
		switch {
		case !reName.MatchString(r.Name) && !(r.Source != "" && reExternal.MatchString(r.Name)):
			return nil, fmt.Errorf("%q is not an account name", r.Name)
		case seen[r.Name]:
			return nil, fmt.Errorf("account %q is there twice", r.Name)
		case !validRole(r.Role):
			return nil, fmt.Errorf("account %q: unknown role %q", r.Name, r.Role)
		case len(r.Salt) != saltBytes || len(r.Hash) != keyBytes:
			return nil, fmt.Errorf("account %q: the stored password is not in this product's form", r.Name)
		case r.Iterations < 1 || r.Iterations > maxIter:
			return nil, fmt.Errorf("account %q: %d iterations", r.Name, r.Iterations)
		case !validTheme(r.Theme):
			return nil, fmt.Errorf("account %q: unknown theme %q", r.Name, r.Theme)
		case len(r.Secret) > 128:
			return nil, fmt.Errorf("account %q: the second factor is not in this product's form", r.Name)
		case !KnownSource(r.Source):
			return nil, fmt.Errorf("account %q: unknown source %q", r.Name, r.Source)
		case r.TOTPOK && len(r.Secret) == 0:
			return nil, fmt.Errorf("account %q: a second factor in force without a secret", r.Name)
		}
		seen[r.Name] = true
		super = super || (r.Role == RoleSuperuser && r.Source == "")
	}
	if !super {
		return nil, errors.New("it holds no superuser account of the gateway's own")
	}
	before, err := s.records()
	if err != nil {
		return nil, err
	}
	old := map[string]record{}
	for _, r := range before {
		old[r.Name] = r
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, r := range recs {
		was, had := old[r.Name]
		delete(old, r.Name)
		ok := 0
		if r.TOTPOK {
			ok = 1
		}
		var secret any
		if len(r.Secret) > 0 {
			secret = r.Secret
		}
		must := 0
		if r.MustChange {
			must = 1
		}
		switch {
		case !had:
			_, err = tx.Exec(`INSERT INTO accounts (name, role, salt, hash, iterations, totp_secret, totp_ok, created, theme, must_change, source) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
				r.Name, r.Role, r.Salt, r.Hash, r.Iterations, secret, ok, r.Created, r.Theme, must, r.Source)
		case same(was, r):
			// Only the colours differ, or nothing: the account is not
			// "changed", so nobody is logged out for it.
			if was.Theme == r.Theme {
				continue
			}
			_, err = tx.Exec(`UPDATE accounts SET theme=? WHERE name=?`, r.Theme, r.Name)
		default:
			changed = append(changed, r.Name)
			// A new password or second factor starts with a clean count,
			// as it does where it was set.
			_, err = tx.Exec(`UPDATE accounts SET role=?, salt=?, hash=?, iterations=?, totp_secret=?, totp_ok=?, created=?, theme=?, must_change=?, source=?,
				totp_step = CASE WHEN totp_secret IS ? THEN totp_step ELSE 0 END, failures=0, locked_until=0 WHERE name=?`,
				r.Role, r.Salt, r.Hash, r.Iterations, secret, ok, r.Created, r.Theme, must, r.Source, secret, r.Name)
		}
		if err != nil {
			return nil, err
		}
	}
	for name := range old {
		changed = append(changed, name)
		if _, err := tx.Exec(`DELETE FROM accounts WHERE name=?`, name); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	sort.Strings(changed)
	return changed, nil
}

func same(a, b record) bool {
	return a.Role == b.Role && bytes.Equal(a.Salt, b.Salt) && bytes.Equal(a.Hash, b.Hash) && a.Iterations == b.Iterations &&
		bytes.Equal(a.Secret, b.Secret) && a.TOTPOK == b.TOTPOK && a.Created == b.Created && a.Source == b.Source
}

func validTheme(t string) bool {
	for _, known := range Themes {
		if known == t {
			return true
		}
	}
	return false
}
