// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package supervise

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRestartsAndStops(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	m := New(func(f string, a ...any) { mu.Lock(); lines = append(lines, f); mu.Unlock() })
	dir := t.TempDir()
	mark := filepath.Join(dir, "runs")
	// Appends a line each time it starts, then exits: it must be started again.
	argv := []string{"sh", "-c", `echo run >> "$0"; sleep 0.05`, mark}
	if !m.Ensure("a", argv, os.Environ()) {
		t.Fatal("not started")
	}
	if m.Ensure("a", argv, os.Environ()) {
		t.Fatal("the same command was started twice")
	}
	waitFor(t, "a restart", func() bool {
		b, _ := os.ReadFile(mark)
		return strings.Count(string(b), "run") >= 2
	})
	m.Stop("a")
	b, _ := os.ReadFile(mark)
	n := strings.Count(string(b), "run")
	time.Sleep(300 * time.Millisecond)
	b, _ = os.ReadFile(mark)
	if strings.Count(string(b), "run") != n {
		t.Fatal("restarted after Stop")
	}
	if len(m.Names()) != 0 {
		t.Fatalf("names %v", m.Names())
	}
}

func TestStopEndsALongRunningProgram(t *testing.T) {
	m := New(func(string, ...any) {})
	m.Ensure("b", []string{"sleep", "600"}, os.Environ())
	time.Sleep(100 * time.Millisecond)
	done := make(chan struct{})
	go func() { m.StopAll(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not end the program")
	}
}

func TestDifferentCommandReplaces(t *testing.T) {
	m := New(func(string, ...any) {})
	defer m.StopAll()
	m.Ensure("c", []string{"sleep", "600"}, nil)
	if !m.Ensure("c", []string{"sleep", "601"}, nil) {
		t.Fatal("a changed command was not restarted")
	}
	if n := m.Names(); len(n) != 1 || n[0] != "c" {
		t.Fatalf("names %v", n)
	}
}
