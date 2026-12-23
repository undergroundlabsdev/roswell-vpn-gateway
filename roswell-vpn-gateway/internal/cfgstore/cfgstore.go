// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package cfgstore keeps the configuration on disk: the running one, the
// candidate being edited, and earlier running ones as revisions. The files
// hold pre-shared keys and are readable by root only.
package cfgstore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/safefile"
)

const (
	dirName   = "config"
	running   = "running.yaml"
	candidate = "candidate.yaml"
	revisions = "revisions"
	keep      = 50
)

// Store is the configuration directory inside the state directory.
type Store struct {
	dir string
	// uuid and name are this gateway's: a configuration is read as this
	// gateway's view of it, and one from before the sections becomes this
	// gateway's own (D164). Empty: configurations are read as they are.
	uuid, name string
}

// SetGateway says which gateway the store is on.
func (s *Store) SetGateway(uuid, name string) { s.uuid, s.name = uuid, name }

// Migrate rewrites the running configuration and the candidate in the
// format with a section per gateway, if they are in the one before. The
// running configuration as it was is kept as a revision. It reports what
// it converted, in words.
func (s *Store) Migrate(now time.Time) ([]string, error) {
	var done []string
	if s.uuid == "" {
		return nil, nil
	}
	for _, name := range []string{running, candidate} {
		old, err := os.ReadFile(filepath.Join(s.dir, name))
		if errors.Is(err, fs.ErrNotExist) || (err == nil && config.IsShared(old)) {
			continue
		}
		if err != nil {
			return done, err
		}
		c, err := config.ParseFor(old, s.uuid, s.name)
		if err != nil {
			return done, fmt.Errorf("%s cannot be converted: %w", name, err)
		}
		if name == running {
			if err := s.keepOld(old, now); err != nil {
				return done, err
			}
		}
		if err := s.write(name, c); err != nil {
			return done, err
		}
		done = append(done, strings.TrimSuffix(name, ".yaml"))
	}
	return done, nil
}

// Open returns the store under stateDir, creating it if needed.
func Open(stateDir string) (*Store, error) {
	s := &Store{dir: filepath.Join(stateDir, dirName)}
	if err := os.MkdirAll(filepath.Join(s.dir, revisions), 0o700); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) read(name string) (*config.Config, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return nil, err
	}
	return config.ParseFor(b, s.uuid, s.name)
}

func (s *Store) write(name string, c *config.Config) error {
	b, err := c.Marshal()
	if err == nil {
		err = config.Fits(b)
	}
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(s.dir, name), b, 0o600)
}

// Running returns the running configuration; an empty one on a gateway
// that has never committed.
func (s *Store) Running() (*config.Config, error) {
	c, err := s.read(running)
	if errors.Is(err, fs.ErrNotExist) {
		return config.New().Owned(s.uuid, s.name), nil
	}
	return c, err
}

// Candidate returns the candidate, which is the running configuration
// until something is loaded.
func (s *Store) Candidate() (*config.Config, error) {
	c, err := s.read(candidate)
	if errors.Is(err, fs.ErrNotExist) {
		return s.Running()
	}
	return c, err
}

// Pending reports whether a candidate differs from the running configuration,
// or a secret was typed into it (PutCandidate).
func (s *Store) Pending() bool {
	c, err1 := s.read(candidate)
	if err1 != nil {
		return false
	}
	if s.Meta().CandidateTyped {
		return true
	}
	r, err2 := s.Running()
	if err2 != nil {
		return true
	}
	a, _ := c.Marshal()
	b, _ := r.Marshal()
	return string(a) != string(b)
}

// Meta is what the store knows about the running configuration beyond its
// text: its revision number, and, for a cluster, what was last the same on
// both members (SPEC §8.2).
type Meta struct {
	// Revision counts the running configurations this gateway has had:
	// each commit, and each configuration taken from the other member,
	// has the next or the other member's number.
	Revision int `json:"revision"`
	// Synced is the hash of the running configuration when it was last the
	// same on both members of the cluster; empty when it never was.
	Synced string `json:"synced,omitempty"`
	// Adopt is true on a new member until it has taken the cluster's
	// configuration in place of its own (SPEC §8.4 step 11), and on a
	// member whose admin chose the other member's configuration.
	Adopt bool `json:"adopt,omitempty"`
	// Force is true on a member whose admin chose its configuration after
	// the two had parted, until the other member has taken it.
	Force bool `json:"force,omitempty"`
	// CandidateBase is the revision the waiting candidate was begun on.
	CandidateBase int `json:"candidate_base,omitempty"`
	// CandidateRevision counts the changes of the candidate, CandidateBy has
	// the last one of each who made any, and CandidateTyped says that a
	// secret was typed into the one that waits (D363).
	CandidateRevision int            `json:"candidate_revision,omitempty"`
	CandidateBy       map[string]int `json:"candidate_by,omitempty"`
	CandidateTyped    bool           `json:"candidate_typed,omitempty"`
	// At and By: when the running configuration became running, and who
	// or what made it so (D318). Kept with it when it is replaced.
	At time.Time `json:"at,omitempty"`
	By string    `json:"by,omitempty"`
}

const metaFile = "meta.json"

// Meta returns the store's record; a store that has none starts at zero.
func (s *Store) Meta() Meta {
	var m Meta
	if b, err := os.ReadFile(filepath.Join(s.dir, metaFile)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (s *Store) saveMeta(m Meta) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(s.dir, metaFile), b, 0o600)
}

// SetSynced records that the running configuration with this hash is now
// the same on both members.
func (s *Store) SetSynced(hash string) error {
	m := s.Meta()
	m.Synced, m.Adopt, m.Force = hash, false, false
	return s.saveMeta(m)
}

// SetAdopt says whether this gateway is to take the other member's
// configuration in place of its own. Forgetting what was in step goes
// with it either way: a cluster that is formed or left starts anew.
func (s *Store) SetAdopt(adopt bool) error {
	m := s.Meta()
	m.Adopt, m.Synced, m.Force = adopt, "", false
	return s.saveMeta(m)
}

// Raise makes the revision at least n+1 and marks this member's
// configuration as the one an admin chose to keep when the two had parted.
func (s *Store) Raise(n int) error {
	if err := s.AtLeast(n + 1); err != nil {
		return err
	}
	m := s.Meta()
	m.Force, m.Adopt = true, false
	return s.saveMeta(m)
}

// AtLeast makes the revision at least n: a configuration that replaces
// the other member's gets a number neither of the two has used.
func (s *Store) AtLeast(n int) error {
	m := s.Meta()
	if m.Revision >= n {
		return nil
	}
	// A waiting candidate was begun on this same configuration.
	if m.CandidateBase == m.Revision {
		m.CandidateBase = n
	}
	m.Revision = n
	return s.saveMeta(m)
}

// RunningText returns the running configuration as it is stored, and its
// hash. A gateway that never committed has no text and the hash of none.
func (s *Store) RunningText() ([]byte, string) {
	b, _ := os.ReadFile(filepath.Join(s.dir, running))
	sum := sha256.Sum256(b)
	return b, hex.EncodeToString(sum[:])
}

// Take makes a configuration that came from the other member the running
// one, byte for byte, with its revision number: the two then hold the same
// file. The one it replaces is kept as a revision. A waiting candidate
// stays, and is now based on a configuration that is no longer running.
func (s *Store) Take(text []byte, revision int, now time.Time, by string) error {
	was := s.candidateText()
	if old, err := os.ReadFile(filepath.Join(s.dir, running)); err == nil {
		if err := s.keepOld(old, now); err != nil {
			return err
		}
	}
	if err := safefile.Write(filepath.Join(s.dir, running), text, 0o600); err != nil {
		return err
	}
	sum := sha256.Sum256(text)
	m := s.Meta()
	m.Revision, m.Synced, m.Adopt, m.Force = revision, hex.EncodeToString(sum[:]), false, false
	m.At, m.By = now.UTC(), by
	if s.candidateText() != was {
		m.candidateChanged("")
	}
	return s.saveMeta(m)
}

// Stale reports whether a candidate waits that was begun on an earlier
// revision than the one running now: the other member's configuration
// arrived meanwhile. Committing it would undo what arrived.
func (s *Store) Stale() bool {
	if _, err := os.Stat(filepath.Join(s.dir, candidate)); err != nil {
		return false
	}
	m := s.Meta()
	return m.CandidateBase != m.Revision
}

// Promote makes c the running configuration, keeps the one it replaces as
// a revision, and drops the candidate.
func (s *Store) Promote(c *config.Config, now time.Time, by string) error {
	was := s.candidateText()
	if old, err := os.ReadFile(filepath.Join(s.dir, running)); err == nil {
		if err := s.keepOld(old, now); err != nil {
			return err
		}
	}
	if err := s.write(running, c); err != nil {
		return err
	}
	m := s.Meta()
	m.Revision++
	m.CandidateBase, m.CandidateTyped = 0, false
	m.At, m.By = now.UTC(), by
	// A commit leaves the candidate what it was; anything else that becomes
	// the running configuration (an undone commit) changes it.
	if now, err := c.Marshal(); err != nil || string(now) != was {
		m.candidateChanged("")
	}
	if err := s.saveMeta(m); err != nil {
		return err
	}
	return s.drop()
}

// Revisions lists the kept revisions' files, newest first.
func (s *Store) Revisions() []string {
	entries, _ := os.ReadDir(filepath.Join(s.dir, revisions))
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".yaml") {
			out = append(out, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

// stampLayout names a kept revision by when it was replaced.
const stampLayout = "20060102T150405.000000000Z"

// note is what is kept beside a revision: its number, and when and by
// whom it was made running (D318).
type note struct {
	Revision int       `json:"revision"`
	At       time.Time `json:"at"`
	By       string    `json:"by,omitempty"`
}

// keepOld keeps the running configuration that is being replaced now, with
// its note, and drops the oldest revisions beyond keep.
func (s *Store) keepOld(old []byte, now time.Time) error {
	id := now.UTC().Format(stampLayout)
	if err := os.WriteFile(filepath.Join(s.dir, revisions, id+".yaml"), old, 0o600); err != nil {
		return err
	}
	m := s.Meta()
	b, _ := json.Marshal(note{Revision: m.Revision, At: m.At, By: m.By})
	if err := os.WriteFile(filepath.Join(s.dir, revisions, id+".json"), b, 0o600); err != nil {
		return err
	}
	s.prune()
	return nil
}

// Revision is a kept configuration as the history shows it (D318).
type Revision struct {
	// ID names it: when it was replaced, as in its file's name.
	ID string `json:"id"`
	// Number is its revision number; 0 when it was kept before numbers
	// were noted.
	Number int `json:"number,omitempty"`
	// Since and Until: when it became running (zero when not noted) and
	// when it was replaced.
	Since time.Time `json:"since,omitempty"`
	Until time.Time `json:"until"`
	By    string    `json:"by,omitempty"`
}

// History lists the kept revisions, newest first.
func (s *Store) History() []Revision {
	var out []Revision
	for _, f := range s.Revisions() {
		id := strings.TrimSuffix(f, ".yaml")
		until, err := time.Parse(stampLayout, id)
		if err != nil {
			continue
		}
		r := Revision{ID: id, Until: until}
		if b, err := os.ReadFile(filepath.Join(s.dir, revisions, id+".json")); err == nil {
			var n note
			if json.Unmarshal(b, &n) == nil {
				r.Number, r.Since, r.By = n.Revision, n.At, n.By
			}
		}
		out = append(out, r)
	}
	return out
}

// RevisionText is a kept revision's file as it is, with its keys.
func (s *Store) RevisionText(id string) ([]byte, error) {
	if _, err := time.Parse(stampLayout, id); err != nil || strings.ContainsAny(id, "/\\") {
		return nil, fmt.Errorf("revision %q does not exist", id)
	}
	b, err := os.ReadFile(filepath.Join(s.dir, revisions, id+".yaml"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("revision %q does not exist", id)
	}
	return b, err
}

// LoadRevision makes a kept revision the candidate, read as this
// gateway's view like the candidate itself, for who loads it. Nothing is
// applied.
func (s *Store) LoadRevision(id, by string) error {
	b, err := s.RevisionText(id)
	if err != nil {
		return err
	}
	c, err := config.ParseFor(b, s.uuid, s.name)
	if err != nil {
		return fmt.Errorf("revision %s cannot be read as a configuration of this release: %w", id, err)
	}
	// A new candidate, begun on what runs now, whatever waited before.
	if err := s.drop(); err != nil {
		return err
	}
	return s.PutCandidate(c, by, false)
}

func (s *Store) prune() {
	for i, name := range s.Revisions() {
		if i >= keep {
			_ = os.Remove(filepath.Join(s.dir, revisions, name))
			_ = os.Remove(filepath.Join(s.dir, revisions, strings.TrimSuffix(name, ".yaml")+".json"))
		}
	}
}
