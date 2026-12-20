// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package cfgstore

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"roswell-vpn-gateway/internal/config"
)

// The candidate has a revision (D363): whoever writes it says which one the
// change was made from, and is refused when somebody else changed it
// meanwhile. It is a number and no hash, as a hash would tell whether a
// secret was guessed right.

// maxChangers bounds the names kept in Meta.CandidateBy.
const maxChangers = 50

// CandidateRevision is the revision of the candidate as it is, from 1. It
// goes up with every change of what Candidate returns, also when the running
// configuration is replaced while no candidate waits, and with every save,
// also one that changes nothing.
func (s *Store) CandidateRevision() int { return s.Meta().CandidateRevision + 1 }

// ChangedSince says whether somebody other than by changed the candidate
// after it had the revision seen, and who did last; "" when that was no
// admin, or is not known.
func (s *Store) ChangedSince(seen int, by string) (who string, changed bool) {
	m, last := s.Meta(), 0
	for name, rev := range m.CandidateBy {
		if name != by && rev+1 > seen && rev >= last {
			who, changed, last = name, true, rev
		}
	}
	// A number that was never given out: the record was lost, or is an
	// earlier release's.
	return who, changed || seen > m.CandidateRevision+1
}

func (m *Meta) candidateChanged(by string) {
	m.CandidateRevision++
	if m.CandidateBy == nil {
		m.CandidateBy = map[string]int{}
	}
	m.CandidateBy[by] = m.CandidateRevision
	for len(m.CandidateBy) > maxChangers {
		oldest := ""
		for name, rev := range m.CandidateBy {
			if name != "" && (oldest == "" || rev < m.CandidateBy[oldest]) {
				oldest = name
			}
		}
		m.CandidateBy[""] = max(m.CandidateBy[""], m.CandidateBy[oldest])
		delete(m.CandidateBy, oldest)
	}
}

func (s *Store) waits() bool {
	_, err := os.Stat(filepath.Join(s.dir, candidate))
	return err == nil
}

// PutCandidate replaces the candidate, for who changed it. A candidate that
// is begun remembers which revision of the running configuration it was
// begun on. typed: the change holds a secret that was typed; the candidate
// then counts as a change until it is committed or discarded, whatever the
// secret is (D363): "nothing to commit" would say that it is the one that
// runs.
func (s *Store) PutCandidate(c *config.Config, by string, typed bool) error {
	m := s.Meta()
	if !s.waits() {
		m.CandidateBase, m.CandidateTyped = m.Revision, false
	}
	m.CandidateTyped = m.CandidateTyped || typed
	m.candidateChanged(by)
	if err := s.saveMeta(m); err != nil {
		return err
	}
	return s.write(candidate, c)
}

// SetCandidate is PutCandidate for a change that is no admin's.
func (s *Store) SetCandidate(c *config.Config) error { return s.PutCandidate(c, "", false) }

// DiscardBy drops the candidate, for who discards it.
func (s *Store) DiscardBy(by string) error {
	if !s.waits() {
		return nil
	}
	m := s.Meta()
	m.candidateChanged(by)
	if err := s.saveMeta(m); err != nil {
		return err
	}
	return s.drop()
}

// Discard drops the candidate.
func (s *Store) Discard() error { return s.DiscardBy("") }

func (s *Store) drop() error {
	err := os.Remove(filepath.Join(s.dir, candidate))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// candidateText is the candidate as it would be read now.
func (s *Store) candidateText() string {
	c, err := s.Candidate()
	if err != nil {
		return ""
	}
	b, _ := c.Marshal()
	return string(b)
}
