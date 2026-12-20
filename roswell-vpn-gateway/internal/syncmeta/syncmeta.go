// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package syncmeta keeps the record by which two cluster members find out
// who holds the newer of something that travels whole (SPEC §8.2): a
// revision that counts its changes, the hash the revision stands for, the
// hash when both last held the same, and an admin's choice. The thing
// itself is kept elsewhere; the caller says what its hash is now.
package syncmeta

import (
	"encoding/json"
	"os"
	"sync"

	"roswell-vpn-gateway/internal/safefile"
)

// Meta is the record.
type Meta struct {
	Revision int    `json:"revision"`
	Hash     string `json:"hash,omitempty"`
	Synced   string `json:"synced,omitempty"`
	// Adopt: this gateway takes the other member's in place of its own.
	// Force: an admin chose this member's.
	Adopt bool `json:"adopt,omitempty"`
	Force bool `json:"force,omitempty"`
}

// Tracker is the record in a file.
type Tracker struct {
	Path string
	mu   sync.Mutex
}

func (t *Tracker) load() Meta {
	var m Meta
	if b, err := os.ReadFile(t.Path); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (t *Tracker) save(m Meta) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return safefile.Write(t.Path, b, 0o600)
}

// State brings the record up to the content as it is now and returns it:
// a hash other than the one the revision stands for is the next revision.
// Content that is empty and was never in step has nothing the other member
// lacks, and is told as unchanged.
func (t *Tracker) State(hash string, empty bool) (Meta, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state(hash, empty)
}

func (t *Tracker) state(hash string, empty bool) (Meta, error) {
	m := t.load()
	if m.Hash != hash {
		if !(m.Hash == "" && empty) {
			m.Revision++
		}
		m.Hash = hash
		if err := t.save(m); err != nil {
			return Meta{}, err
		}
	}
	if m.Synced == "" && empty {
		m.Synced = hash
	}
	return m, nil
}

// Out is State for content about to be sent: its revision is made at least
// the given number, one neither member has used.
func (t *Tracker) Out(hash string, empty bool, atLeast int) (Meta, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	m, err := t.state(hash, empty)
	if err != nil {
		return Meta{}, err
	}
	if m.Revision < atLeast {
		stored := t.load()
		stored.Revision, m.Revision = atLeast, atLeast
		if err := t.save(stored); err != nil {
			return Meta{}, err
		}
	}
	return m, nil
}

// Begin starts a record that is not there yet at another's revision, for
// content that is the other's and something more: its numbers go on.
func (t *Tracker) Begin(other *Tracker) error {
	if _, err := os.Stat(t.Path); err == nil {
		return nil
	}
	other.mu.Lock()
	m := other.load()
	other.mu.Unlock()
	return t.change(func(mine *Meta) { mine.Revision = m.Revision })
}

func (t *Tracker) change(f func(m *Meta)) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.load()
	f(&m)
	return t.save(m)
}

// SetSynced records that the content with this hash is on both members.
func (t *Tracker) SetSynced(hash string) error {
	return t.change(func(m *Meta) { m.Synced, m.Adopt, m.Force = hash, false, false })
}

// SetAdopt says whether this gateway takes the other member's; what was
// in step is forgotten either way.
func (t *Tracker) SetAdopt(adopt bool) error {
	return t.change(func(m *Meta) { m.Adopt, m.Synced, m.Force = adopt, "", false })
}

// Chosen forgets an admin's choice: it was carried out without this record.
func (t *Tracker) Chosen() error {
	if m := t.read(); !m.Adopt && !m.Force {
		return nil
	}
	return t.change(func(m *Meta) { m.Adopt, m.Force = false, false })
}

func (t *Tracker) read() Meta {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.load()
}

// Raise makes the revision at least n+1 and marks this member's content
// as the one an admin chose to keep.
func (t *Tracker) Raise(n int) error {
	return t.change(func(m *Meta) {
		if m.Revision < n+1 {
			m.Revision = n + 1
		}
		m.Force, m.Adopt = true, false
	})
}

// Took records that the other member's content, with its revision, is now
// this gateway's: the two hold the same.
func (t *Tracker) Took(revision int, hash string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.save(Meta{Revision: revision, Hash: hash, Synced: hash})
}
