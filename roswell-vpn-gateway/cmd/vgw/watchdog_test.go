// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/control"
)

// "vgw show watchdog" (D341), and "vgw show watch", its name of before,
// give the same report; the usage text names the new one only.
func TestShowWatchdogAndItsOldName(t *testing.T) {
	dir := t.TempDir()
	ln, err := net.Listen("unix", filepath.Join(dir, "vgwd.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go control.Serve(ln, func(net.Conn) error { return nil }, func(r control.Request) control.Response {
		if r.Op == control.OpOverview {
			return control.Response{OK: true, Overview: &control.Overview{Watch: &control.WatchReport{Running: true}}}
		}
		return control.Response{Error: "unexpected " + r.Op}
	})
	sockets(t, filepath.Join(dir, "vgwd.sock"), filepath.Join(dir, "none.sock"))
	show := func(which string) string {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout := os.Stdout
		os.Stdout = w
		rc := run([]string{"show", which})
		os.Stdout = stdout
		w.Close()
		b, _ := io.ReadAll(r)
		if rc != 0 {
			t.Fatalf("show %s: exit %d: %s", which, rc, b)
		}
		return string(b)
	}
	got, old := show("watchdog"), show("watch")
	if !strings.Contains(got, "Left to an admin: nothing.") || got != old {
		t.Errorf("watchdog %q, watch %q", got, old)
	}
	if !strings.Contains(usage, "vgw show watchdog ") || strings.Contains(usage, "vgw show watch ") {
		t.Error("the usage text should name vgw show watchdog only")
	}
	// Not running: the message names the watchdog's unit.
	if !strings.Contains(watchdogDown(), "journalctl -u roswell-watchdog.service") {
		t.Error("not-running message")
	}
}

func watchdogDown() string {
	r, w, _ := os.Pipe()
	stdout := os.Stdout
	os.Stdout = w
	printWatch(&control.WatchReport{})
	os.Stdout = stdout
	w.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}
