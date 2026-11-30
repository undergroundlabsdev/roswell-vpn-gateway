// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package confirm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)

func TestNothingPending(t *testing.T) {
	dir := t.TempDir()
	if _, pending, err := Pending(dir); pending || err != nil {
		t.Fatalf("pending=%v err=%v", pending, err)
	}
	if err := Confirm(dir); !errors.Is(err, ErrNothingPending) {
		t.Fatalf("err = %v", err)
	}
	if got := Wait(context.Background(), dir, time.Now, time.Millisecond); got != Confirmed {
		t.Fatalf("outcome %v", got)
	}
}

func TestConfirmInTime(t *testing.T) {
	dir := t.TempDir()
	if err := Arm(dir, t0.Add(DefaultTimeout)); err != nil {
		t.Fatal(err)
	}
	if d, pending, err := Pending(dir); !pending || err != nil || !d.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("deadline=%v pending=%v err=%v", d, pending, err)
	}
	done := make(chan Outcome)
	go func() { done <- Wait(context.Background(), dir, func() time.Time { return t0 }, time.Millisecond) }()
	time.Sleep(10 * time.Millisecond)
	if err := Confirm(dir); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got != Confirmed {
		t.Fatalf("outcome %v", got)
	}
}

func TestExpires(t *testing.T) {
	dir := t.TempDir()
	if err := Arm(dir, t0.Add(DefaultTimeout)); err != nil {
		t.Fatal(err)
	}
	var clock atomic.Int64
	clock.Store(t0.Unix())
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	done := make(chan Outcome)
	go func() { done <- Wait(context.Background(), dir, now, time.Millisecond) }()
	select {
	case got := <-done:
		t.Fatalf("returned %v before the deadline", got)
	case <-time.After(20 * time.Millisecond):
	}
	clock.Store(t0.Add(DefaultTimeout).Unix()) // exactly the deadline counts as passed
	if got := <-done; got != Expired {
		t.Fatalf("outcome %v", got)
	}
	// The marker stays until the undo has removed it.
	if _, pending, _ := Pending(dir); !pending {
		t.Fatal("marker gone after expiry")
	}
}

// A deadline already in the past when vgwd starts (the machine was
// rebooted during the wait) expires at once.
func TestExpiredAcrossReboot(t *testing.T) {
	dir := t.TempDir()
	if err := Arm(dir, t0); err != nil {
		t.Fatal(err)
	}
	if got := Wait(context.Background(), dir, func() time.Time { return t0.Add(time.Hour) }, time.Hour); got != Expired {
		t.Fatalf("outcome %v", got)
	}
}

func TestDamagedMarkerCountsAsExpired(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, pending, err := Pending(dir); !pending || err == nil {
		t.Fatalf("pending=%v err=%v", pending, err)
	}
	if got := Wait(context.Background(), dir, time.Now, time.Hour); got != Expired {
		t.Fatalf("outcome %v", got)
	}
}

func TestStopKeepsMarker(t *testing.T) {
	dir := t.TempDir()
	if err := Arm(dir, t0.Add(DefaultTimeout)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := Wait(ctx, dir, func() time.Time { return t0 }, time.Hour); got != Stopped {
		t.Fatalf("outcome %v", got)
	}
	if _, pending, _ := Pending(dir); !pending {
		t.Fatal("stopping vgwd confirmed the conversion")
	}
}
