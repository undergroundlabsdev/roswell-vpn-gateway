// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package confirm is the conversion's safety net (SPEC §3 step 7): the
// conversion is applied with a timer, and unless the admin confirms in time
// that the gateway is still reachable, it is undone and the machine reboots
// into its earlier network configuration.
//
// The deadline is a time of day kept in a file, so it survives a reboot or
// a restart of vgwd during the wait.
package confirm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// FileName is the marker inside the state directory. It exists only while
// a conversion waits for its confirmation.
const FileName = "confirm-pending.json"

// DefaultTimeout is the time the admin has (SPEC §3).
const DefaultTimeout = 10 * time.Minute

type marker struct {
	Deadline time.Time `json:"deadline"`
}

// Arm starts the wait: the conversion must be confirmed before deadline.
func Arm(dir string, deadline time.Time) error {
	b, err := json.Marshal(marker{Deadline: deadline.UTC()})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, FileName+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, FileName))
}

// Pending returns the deadline of a conversion that waits for confirmation.
// A marker that cannot be read counts as pending and already expired: when
// in doubt the conversion is undone, never silently kept.
func Pending(dir string) (deadline time.Time, pending bool, err error) {
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, true, err
	}
	var m marker
	if err := json.Unmarshal(b, &m); err != nil || m.Deadline.IsZero() {
		return time.Time{}, true, fmt.Errorf("%s is damaged", FileName)
	}
	return m.Deadline, true, nil
}

// ErrNothingPending means there was no conversion to confirm.
var ErrNothingPending = errors.New("no conversion is waiting for confirmation")

// Confirm ends the wait: the conversion stays.
func Confirm(dir string) error {
	err := os.Remove(filepath.Join(dir, FileName))
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNothingPending
	}
	return err
}

// Outcome of Wait.
type Outcome int

const (
	// Confirmed: the admin confirmed, or nothing was pending.
	Confirmed Outcome = iota
	// Expired: the deadline passed without confirmation.
	Expired
	// Stopped: the context ended first; the marker is still there.
	Stopped
)

// Wait blocks until the conversion is confirmed, the deadline passes or ctx
// ends. now and poll are parameters so tests need no real waiting.
func Wait(ctx context.Context, dir string, now func() time.Time, poll time.Duration) Outcome {
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		deadline, pending, err := Pending(dir)
		switch {
		case !pending:
			return Confirmed
		case err != nil, !now().Before(deadline):
			return Expired
		}
		select {
		case <-ctx.Done():
			return Stopped
		case <-t.C:
		}
	}
}
