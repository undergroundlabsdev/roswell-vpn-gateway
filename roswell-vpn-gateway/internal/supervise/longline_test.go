// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package supervise

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
)

// A program that writes a line longer than any reader's limit is still
// read to its end: nobody else empties its pipe, and a program that cannot
// write its log stands still (D359). The line is cut, so that the journal
// takes it as one entry.
func TestALongLineDoesNotStopTheReading(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	m := New(func(f string, a ...any) { mu.Lock(); lines = append(lines, fmt.Sprintf(f, a...)); mu.Unlock() })
	defer m.StopAll()
	m.Ensure("a", []string{"sh", "-c", `head -c 1000000 /dev/zero | tr '\0' x; echo; echo after; exec sleep 600`}, os.Environ())
	waitFor(t, "the line after the long one", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(lines) > 0 && lines[len(lines)-1] == "a: after"
	})
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 2 {
		t.Fatalf("%d lines, want the long one and the one after it", len(lines))
	}
	if n := len(lines[0]); n > 32<<10 {
		t.Errorf("the long line was passed on with %d characters", n)
	}
	if !strings.HasSuffix(lines[0], "[cut]") {
		t.Errorf("the long line does not say that it was cut: ...%q", lines[0][max(0, len(lines[0])-20):])
	}
}
