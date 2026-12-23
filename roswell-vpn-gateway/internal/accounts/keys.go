// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package accounts

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"roswell-vpn-gateway/internal/sshkey"
)

// The SSH keys of the accounts (D362). SSH takes a key and nothing else,
// and a superuser's are the ones kept here. Only a superuser logs in over
// SSH (D322), so only a superuser has any: an account that stops being one,
// or is deleted, loses its keys there and then, and does not get them back
// with the role or the name.

// MaxKeys is how many keys an account may have, and maxRemoved how many that
// were removed are remembered.
const (
	MaxKeys    = 20
	maxRemoved = 100
)

// SSHKey is one key of an account.
type SSHKey struct {
	sshkey.Key
	Added time.Time
}

// Errors a caller may show.
var (
	ErrKeyRole = errors.New("only a superuser logs in over SSH. An account with a different role cannot have SSH keys")
	ErrKeyHad  = errors.New("the account has that key already")
	ErrNoKey   = errors.New("the account does not have that key")
	ErrKeysMax = fmt.Errorf("an account can have a maximum of %d SSH keys. Remove a key first", MaxKeys)
)

// keySchema: born is when the account was created, which tells it from
// another that gets its name later. A key that was removed stays, as no key
// of the account's any more: the other member of a cluster would give it
// back otherwise, when the keys of both are put together (D364). It is one
// when it was added after removed.
const keySchema = `CREATE TABLE IF NOT EXISTS ssh_keys (name TEXT NOT NULL, key TEXT NOT NULL, comment TEXT NOT NULL,
	added INTEGER NOT NULL, removed INTEGER NOT NULL DEFAULT 0, born INTEGER NOT NULL, PRIMARY KEY (name, key))`

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// purgeKeys deletes the keys no superuser has, and the login names of
// accounts that are gone (identity.go). It runs after every change of an
// account, so that no way of changing one can leave them.
func purgeKeys(db execer) error {
	if _, err := db.Exec(`DELETE FROM login_names WHERE NOT EXISTS
		(SELECT 1 FROM accounts a WHERE a.name=login_names.name AND a.created=login_names.born AND a.source<>'')`); err != nil {
		return err
	}
	_, err := db.Exec(`DELETE FROM ssh_keys WHERE NOT EXISTS
		(SELECT 1 FROM accounts a WHERE a.name=ssh_keys.name AND a.created=ssh_keys.born AND a.role=?)`, RoleSuperuser)
	return err
}

// Keys returns an account's keys, the oldest first.
func (s *Store) Keys(name string) ([]SSHKey, error) {
	rows, err := s.db.Query(`SELECT key, comment, added FROM ssh_keys WHERE name=? AND (removed=0 OR added>removed) ORDER BY added, key`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SSHKey
	for rows.Next() {
		var text, comment string
		var added int64
		if err := rows.Scan(&text, &comment, &added); err != nil {
			return nil, err
		}
		k, err := sshkey.Parse(text)
		if err != nil {
			return nil, fmt.Errorf("a stored SSH key of %s: %w", name, err)
		}
		k.Comment = comment
		out = append(out, SSHKey{Key: k, Added: time.Unix(added, 0)})
	}
	return out, rows.Err()
}

// AddKey gives an account a key.
func (s *Store) AddKey(name string, k sshkey.Key) error {
	r, err := s.get(name)
	if err != nil {
		return err
	}
	if r.Role != RoleSuperuser {
		return ErrKeyRole
	}
	have, err := s.Keys(name)
	if err != nil {
		return err
	}
	for _, h := range have {
		if h.Text() == k.Text() {
			return ErrKeyHad
		}
	}
	if len(have) >= MaxKeys {
		return ErrKeysMax
	}
	now := s.Now().Unix()
	_, err = s.db.Exec(`INSERT INTO ssh_keys (name, key, comment, added, born) VALUES (?,?,?,?,?)
		ON CONFLICT (name, key) DO UPDATE SET comment=excluded.comment, added=MAX(excluded.added, removed+1), born=excluded.born`,
		name, k.Text(), sshkey.Comment(k.Comment), now, r.Created.Unix())
	return err
}

// DeleteKey takes the key with that fingerprint from an account.
func (s *Store) DeleteKey(name, fingerprint string) (SSHKey, error) {
	if _, err := s.get(name); err != nil {
		return SSHKey{}, err
	}
	have, err := s.Keys(name)
	if err != nil {
		return SSHKey{}, err
	}
	for _, h := range have {
		if h.Fingerprint() == fingerprint {
			if _, err := s.db.Exec(`UPDATE ssh_keys SET removed=MAX(?, added, 1) WHERE name=? AND key=?`, s.Now().Unix(), name, h.Text()); err != nil {
				return h, err
			}
			return h, pruneKeys(s.db)
		}
	}
	return SSHKey{}, ErrNoKey
}

// keyRecord is a key as the members of a cluster exchange it, beside the
// accounts: a member of an earlier release refuses accounts with a field
// it does not know, so the keys are not in them (sync.go).
type keyRecord struct {
	Name    string `json:"name"`
	Key     string `json:"key"`
	Comment string `json:"comment,omitempty"`
	Added   int64  `json:"added"`
	// Removed: when the key was last removed. It is one of the account's
	// only when it was added after that (D364).
	Removed int64 `json:"removed,omitempty"`
}

// ExportKeys returns the keys of every account, always in the same bytes
// for the same keys.
func (s *Store) ExportKeys() ([]byte, error) { return exportKeys(s.db) }

func exportKeys(db querier) ([]byte, error) {
	out, err := keyRecords(db)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func keyRecords(db querier) ([]keyRecord, error) {
	rows, err := db.Query(`SELECT name, key, comment, added, removed FROM ssh_keys ORDER BY name, key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []keyRecord{}
	for rows.Next() {
		var r keyRecord
		if err := rows.Scan(&r.Name, &r.Key, &r.Comment, &r.Added, &r.Removed); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// parseKeys checks the keys another member, or a bundle, brings with its
// accounts.
func parseKeys(data []byte, accounts []record) ([]keyRecord, error) {
	if len(data) > MaxExport {
		return nil, errors.New("the SSH key data is too large")
	}
	var recs []keyRecord
	if err := json.Unmarshal(data, &recs); err != nil {
		return nil, fmt.Errorf("the SSH key data cannot be read: %w", err)
	}
	super := map[string]bool{}
	for _, a := range accounts {
		super[a.Name] = a.Role == RoleSuperuser
	}
	seen := map[string]bool{}
	for _, r := range recs {
		k, err := sshkey.Parse(r.Key)
		switch {
		case err != nil:
			return nil, fmt.Errorf("an SSH key of %q: %w", r.Name, err)
		case k.Text() != r.Key || sshkey.Comment(r.Comment) != r.Comment:
			return nil, fmt.Errorf("an SSH key of %q does not have the format of this product", r.Name)
		case !super[r.Name]:
			return nil, fmt.Errorf("an SSH key of %q: the account is not a superuser", r.Name)
		case r.Added < 0 || r.Removed < 0:
			return nil, fmt.Errorf("an SSH key of %q has a time that is not correct", r.Name)
		case seen[r.Name+" "+r.Key]:
			return nil, fmt.Errorf("an SSH key of %q occurs two times", r.Name)
		}
		seen[r.Name+" "+r.Key] = true
	}
	return recs, nil
}

// mergeKeys puts the keys that are here and the other member's together
// (D364). Of a key that both know the latest adding and the latest removal
// count: it is there when it was added after it was removed, with the name
// of that time. That comes to the same on both members, whichever does it,
// in whichever order and however often: nobody has to choose, a key that
// nobody removed is never lost, and one that was removed does not come back.
func mergeKeys(tx querier, theirs []keyRecord) ([]keyRecord, error) {
	all, err := keyRecords(tx)
	if err != nil {
		return nil, err
	}
	at := map[string]int{}
	for i, r := range all {
		at[r.Name+" "+r.Key] = i
	}
	for _, r := range theirs {
		i, ok := at[r.Name+" "+r.Key]
		if !ok {
			all = append(all, r)
			continue
		}
		was := &all[i]
		if r.Added > was.Added || r.Added == was.Added && r.Comment > was.Comment {
			was.Added, was.Comment = r.Added, r.Comment
		}
		was.Removed = max(was.Removed, r.Removed)
	}
	return all, nil
}

// pruneKeys forgets the oldest removals of an account past maxRemoved.
func pruneKeys(db execer) error {
	_, err := db.Exec(`DELETE FROM ssh_keys WHERE added<=removed AND removed>0 AND
		(SELECT COUNT(*) FROM ssh_keys n WHERE n.name=ssh_keys.name AND n.added<=n.removed AND n.removed>0
			AND (n.removed>ssh_keys.removed OR n.removed=ssh_keys.removed AND n.key>ssh_keys.key))>=?`, maxRemoved)
	return err
}

// putKeys stores the keys in place of all that are here.
func putKeys(tx execer, recs []keyRecord) error {
	if _, err := tx.Exec(`DELETE FROM ssh_keys`); err != nil {
		return err
	}
	for _, r := range recs {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO ssh_keys (name, key, comment, added, removed, born)
			SELECT ?, ?, ?, ?, ?, created FROM accounts WHERE name=?`, r.Name, r.Key, r.Comment, r.Added, r.Removed, r.Name); err != nil {
			return err
		}
	}
	return pruneKeys(tx)
}
