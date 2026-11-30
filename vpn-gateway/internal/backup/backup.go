// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package backup decides when a scheduled backup is due and keeps what
// the last one did (D320). vgwd makes and uploads it.
package backup

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/safefile"
)

// Retry is how long after a failed attempt the next one is made.
const Retry = 30 * time.Minute

// Last is what the last backups did.
type Last struct {
	// Attempt: when the last one began; Success: when the last one that
	// worked did. File: what that one uploaded; Error: why the last
	// attempt failed, if it did.
	Attempt time.Time `json:"attempt,omitempty"`
	Success time.Time `json:"success,omitempty"`
	File    string    `json:"file,omitempty"`
	Error   string    `json:"error,omitempty"`
}

// slot is the latest time a backup was to be made at, not after now.
func slot(b *config.Backups, now time.Time) (time.Time, bool) {
	t, err := time.ParseInLocation("15:04", b.Time, now.Location())
	if err != nil {
		return time.Time{}, false
	}
	s := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, now.Location())
	switch b.Schedule {
	case config.BackupDaily:
		if s.After(now) {
			s = s.AddDate(0, 0, -1)
		}
	case config.BackupWeekly:
		want := -1
		for i, d := range config.Weekdays {
			if d == b.Weekday {
				want = i
			}
		}
		if want < 0 {
			return time.Time{}, false
		}
		back := (int(s.Weekday()) - want + 7) % 7
		s = s.AddDate(0, 0, -back)
		if s.After(now) {
			s = s.AddDate(0, 0, -7)
		}
	default:
		return time.Time{}, false
	}
	return s, true
}

// Due reports whether a backup is to be made now: its time has passed and
// none has worked since, and the last attempt, if it failed, is Retry old.
func Due(b *config.Backups, now time.Time, last Last) bool {
	if !b.On() {
		return false
	}
	s, ok := slot(b, now)
	// A success stamped while the clock was ahead counts for nothing.
	if last.Success.After(now) {
		last.Success, last.Attempt = time.Time{}, time.Time{}
	}
	if !ok || !last.Success.Before(s) {
		return false
	}
	return last.Attempt.Before(s) || now.Sub(last.Attempt) >= Retry
}

// Name is the file a backup is uploaded as.
func Name(host string, at time.Time) string {
	return host + "-" + at.Format("20060102-1504") + ".bundle"
}

// The files in vgwd's state directory.
const (
	Dir      = "backup"
	KeyFile  = "id_ed25519"
	LastFile = "last.json"
)

// Load reads what the last backups did; none is a zero Last.
func Load(stateDir string) Last {
	var l Last
	b, err := os.ReadFile(filepath.Join(stateDir, Dir, LastFile))
	if errors.Is(err, fs.ErrNotExist) || err != nil {
		return l
	}
	_ = json.Unmarshal(b, &l)
	return l
}

// Save keeps it.
func Save(stateDir string, l Last) error {
	if err := os.MkdirAll(filepath.Join(stateDir, Dir), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(l)
	return safefile.Write(filepath.Join(stateDir, Dir, LastFile), b, 0o600)
}
