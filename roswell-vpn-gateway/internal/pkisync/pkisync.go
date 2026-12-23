// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package pkisync keeps what the two members of a cluster need to know to
// hold the same PKI (SPEC §8.2): the PKI is a directory of files, it has a
// revision that counts its changes, and it travels whole, private keys
// included. Nothing is merged; the rules of who sends are those of the
// configuration (cluster.SyncAction).
package pkisync

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"roswell-vpn-gateway/internal/safefile"
)

const (
	dirName    = "pki"
	metaFile   = "pki-sync.json"
	newName    = "pki.new"
	beforeName = "pki.before"

	// MaxBytes and MaxFiles bound a PKI that is sent or taken. The
	// channel carries one message of at most 8 MiB, and the files travel
	// in base64.
	MaxBytes = 4 << 20
	MaxFiles = 4000
	maxDepth = 6
)

// The parts of the PKI directory: the store the IKE daemons are fed from,
// and what the gateway's own CAs keep.
var tops = map[string]bool{"store": true, "ca": true}

var reElem = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)

// Meta is what is remembered beside the PKI.
type Meta struct {
	// Revision counts the changes of the PKI; Hash is the content the
	// number stands for.
	Revision int    `json:"revision"`
	Hash     string `json:"hash,omitempty"`
	// Synced is the hash when both members last held the same.
	Synced string `json:"synced,omitempty"`
	// Adopt: this gateway takes the other member's PKI in place of its
	// own. Force: an admin chose this member's.
	Adopt bool `json:"adopt,omitempty"`
	Force bool `json:"force,omitempty"`
}

// Store is the PKI of one gateway as a thing to synchronise.
type Store struct {
	// StateDir holds the directory "pki" and, beside it, the record.
	StateDir string
	mu       sync.Mutex
}

func (s *Store) root() string { return filepath.Join(s.StateDir, dirName) }

// Recover finishes a replacement that was interrupted between its two
// steps. It is called once, at start.
func (s *Store) Recover() {
	if _, err := os.Stat(s.root()); errors.Is(err, fs.ErrNotExist) {
		if _, err := os.Stat(filepath.Join(s.StateDir, newName)); err == nil {
			_ = os.Rename(filepath.Join(s.StateDir, newName), s.root())
			return
		}
	}
	_ = os.RemoveAll(filepath.Join(s.StateDir, newName))
}

// Files reads the whole PKI: path below the PKI directory, with forward
// slashes, to content. Only regular files count.
func (s *Store) Files() (map[string][]byte, error) {
	out := map[string][]byte{}
	total := 0
	for top := range tops {
		base := filepath.Join(s.root(), top)
		err := filepath.WalkDir(base, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				return err
			}
			if !e.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(s.root(), p)
			if err != nil {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			total += len(b)
			out[filepath.ToSlash(rel)] = b
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if total > MaxBytes || len(out) > MaxFiles {
		return out, fmt.Errorf("the PKI is too large to synchronize: %d files and %d bytes. The maximum is %d files and %d bytes", len(out), total, MaxFiles, MaxBytes)
	}
	return out, nil
}

// Hash is the hash by which two members compare their PKI.
func Hash(files map[string][]byte) string {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s\x00%d\x00", n, len(files[n]))
		h.Write(files[n])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Store) meta() Meta {
	var m Meta
	if b, err := os.ReadFile(filepath.Join(s.StateDir, metaFile)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (s *Store) save(m Meta) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(s.StateDir, metaFile), b, 0o600)
}

// current reads the PKI and brings the record up to it: a content other
// than the one the revision stands for is the next revision. Whatever
// changes the PKI is counted this way, with nothing to remember at each
// place that changes it.
func (s *Store) current() (Meta, map[string][]byte, error) {
	files, err := s.Files()
	if err != nil {
		return Meta{}, nil, err
	}
	m, hash := s.meta(), Hash(files)
	if m.Hash != hash {
		// The first look at a PKI that holds nothing is not a change.
		if !(m.Hash == "" && len(files) == 0) {
			m.Revision++
		}
		m.Hash = hash
		if err := s.save(m); err != nil {
			return Meta{}, nil, err
		}
	}
	// A PKI that never held anything has nothing the other member lacks.
	if m.Synced == "" && len(files) == 0 {
		m.Synced = hash
	}
	return m, files, nil
}

// State returns the record, brought up to the PKI as it is now.
func (s *Store) State() (Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, _, err := s.current()
	return m, err
}

// Out returns the PKI to send, its revision made at least the given
// number: what replaces the other member's has a number neither has used.
func (s *Store) Out(atLeast int) (Meta, map[string][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, files, err := s.current()
	if err != nil {
		return Meta{}, nil, err
	}
	if m.Revision < atLeast {
		m.Revision = atLeast
		if err := s.save(m); err != nil {
			return Meta{}, nil, err
		}
	}
	return m, files, nil
}

func (s *Store) change(f func(m *Meta)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, _, err := s.current()
	if err != nil {
		return err
	}
	// current may have filled Synced in for an empty PKI; what is stored
	// is what f leaves.
	f(&m)
	return s.save(m)
}

// SetSynced records that the PKI with this hash is on both members.
func (s *Store) SetSynced(hash string) error {
	return s.change(func(m *Meta) { m.Synced, m.Adopt, m.Force = hash, false, false })
}

// SetAdopt says whether this gateway is to take the other member's PKI in
// place of its own; what was in step is forgotten either way.
func (s *Store) SetAdopt(adopt bool) error {
	return s.change(func(m *Meta) { m.Adopt, m.Synced, m.Force = adopt, "", false })
}

// Raise makes the revision at least n+1 and marks this member's PKI as the
// one an admin chose to keep.
func (s *Store) Raise(n int) error {
	return s.change(func(m *Meta) {
		if m.Revision < n+1 {
			m.Revision = n + 1
		}
		m.Force, m.Adopt = true, false
	})
}

// Check refuses a set of files that is not a PKI as this product keeps
// it: every path below one of the known parts, made of plain names.
func Check(files map[string][]byte) error {
	if len(files) > MaxFiles {
		return fmt.Errorf("%d files. The maximum is %d", len(files), MaxFiles)
	}
	total := 0
	for name, b := range files {
		parts := strings.Split(name, "/")
		if len(parts) < 2 || len(parts) > maxDepth || !tops[parts[0]] {
			return fmt.Errorf("%q is not a location in the PKI", name)
		}
		for _, p := range parts {
			if !reElem.MatchString(p) {
				return fmt.Errorf("%q is not a name that the PKI uses", name)
			}
		}
		total += len(b)
	}
	if total > MaxBytes {
		return fmt.Errorf("%d bytes. The maximum is %d", total, MaxBytes)
	}
	// No name may be both a file and a directory.
	for name := range files {
		for dir := filepath.ToSlash(filepath.Dir(name)); dir != "."; dir = filepath.ToSlash(filepath.Dir(dir)) {
			if _, clash := files[dir]; clash {
				return fmt.Errorf("%q is both a file and a directory", dir)
			}
		}
	}
	return nil
}

// Take replaces this gateway's PKI by the other member's, whole, with its
// revision number. The PKI that was replaced is kept beside it, once, as
// "pki.before", readable by root only.
func (s *Store) Take(files map[string][]byte, revision int) error {
	if err := Check(files); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fresh := filepath.Join(s.StateDir, newName)
	before := filepath.Join(s.StateDir, beforeName)
	if err := os.RemoveAll(fresh); err != nil {
		return err
	}
	if err := os.Mkdir(fresh, 0o700); err != nil {
		return err
	}
	for top := range tops {
		if err := os.Mkdir(filepath.Join(fresh, top), 0o700); err != nil {
			return err
		}
	}
	for name, b := range files {
		p := filepath.Join(fresh, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(before); err != nil {
		return err
	}
	if err := os.Rename(s.root(), before); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(fresh, s.root()); err != nil {
		// Back to what was there.
		_ = os.Rename(before, s.root())
		return err
	}
	hash := Hash(files)
	return s.save(Meta{Revision: revision, Hash: hash, Synced: hash})
}
