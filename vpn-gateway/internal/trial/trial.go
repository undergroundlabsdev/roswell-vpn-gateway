// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package trial keeps a commit that could lock every admin out on trial:
// it is in force, and it is undone unless an admin confirms, over a
// connection made after the commit, that the gateway can still be reached
// (SPEC §7). Today one change is of that kind: the admin networks.
//
// The marker is a file, so a restart of vgwd or of the machine during the
// wait does not keep the change: a marker found at start is undone.
package trial

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/config"
)

// FileName is the marker inside the state directory.
const FileName = "commit-on-trial.json"

// Timeout is the time an admin has to confirm.
const Timeout = 5 * time.Minute

// Marker is a commit on trial.
type Marker struct {
	Deadline time.Time `json:"deadline"`
	// Since is when the commit was in force. Only a connection made after
	// it shows that the gateway can still be reached.
	Since time.Time `json:"since"`
	// Previous is the configuration to return to, as text. It holds
	// pre-shared keys: the file is readable by root only.
	Previous string `json:"previous"`
}

// Needed reports whether going from one configuration to the other must be
// confirmed: the admin networks change, and the new list is not empty (an
// empty list admits every address and can lock nobody out); or the
// gateway's management addresses or routes change.
func Needed(from, to *config.Config) bool {
	norm := func(l []string) string {
		c := append([]string(nil), l...)
		sort.Strings(c)
		return strings.Join(c, ",")
	}
	if len(to.Management.AdminNetworks) > 0 &&
		norm(from.Management.AdminNetworks) != norm(to.Management.AdminNetworks) {
		return true
	}
	// The management addresses, default routes or static routes change
	// (D174): the admin may be reaching the gateway by the ones that go.
	return !to.System.Empty() && to.System.NetworkKey() != "||" && to.System.NetworkKey() != "" && from.System.NetworkKey() != to.System.NetworkKey()
}

// Arm records a commit on trial.
func Arm(dir string, m Marker) error {
	m.Deadline, m.Since = m.Deadline.UTC(), m.Since.UTC()
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, FileName+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, FileName))
}

// Pending returns the commit on trial, or nil when there is none.
func Pending(dir string) (*Marker, error) {
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m := &Marker{}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, err
	}
	return m, nil
}

// Clear ends the trial, whichever way it went.
func Clear(dir string) error {
	err := os.Remove(filepath.Join(dir, FileName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Fresh reports whether a connection that began at connSince shows that
// the gateway can still be reached under the commit on trial.
func (m *Marker) Fresh(connSince time.Time) bool { return connSince.After(m.Since) }
