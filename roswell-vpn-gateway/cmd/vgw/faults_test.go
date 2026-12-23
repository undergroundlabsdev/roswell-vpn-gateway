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

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// capture runs a command with its standard input from a pipe and returns
// what it wrote.
func capture(t *testing.T, stdin string, args ...string) (rc int, out, errs string) {
	t.Helper()
	dir := t.TempDir()
	open := func(name, text string) *os.File {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(text)
		_, _ = f.Seek(0, io.SeekStart)
		return f
	}
	in, o, e := open("in", stdin), open("out", ""), open("err", "")
	i0, o0, e0 := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = in, o, e
	rc = run(args)
	os.Stdin, os.Stdout, os.Stderr = i0, o0, e0
	read := func(f *os.File) string {
		_, _ = f.Seek(0, io.SeekStart)
		b, _ := io.ReadAll(f)
		f.Close()
		return string(b)
	}
	in.Close()
	return rc, read(o), read(e)
}

// vgwdStandIn answers as vgwd, and remembers what it was asked.
func vgwdStandIn(t *testing.T, answer func(control.Request) control.Response) *[]control.Request {
	t.Helper()
	dir, err := os.MkdirTemp("", "vgwf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "vgwd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var asked []control.Request
	go control.Serve(ln, func(net.Conn) error { return nil }, func(r control.Request) control.Response {
		asked = append(asked, r)
		return answer(r)
	})
	sockets(t, sock, filepath.Join(dir, "none"))
	return &asked
}

// What an admin wrote in "vgw edit" is kept when it cannot be read as a
// configuration: an hour's work went with one wrong indent (D362).
func TestEditKeepsTheText(t *testing.T) {
	text, err := (&config.Config{SchemaVersion: config.SchemaVersion}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	refuse, outdated := "", false
	asked := vgwdStandIn(t, func(r control.Request) control.Response {
		if r.Op == control.OpShow {
			return control.Response{OK: true, Text: string(text), CandidateRevision: 7}
		}
		if refuse != "" {
			return control.Response{Error: refuse, Changed: outdated}
		}
		return control.Response{OK: true}
	})
	dir := t.TempDir()
	editor := filepath.Join(dir, "editor")
	if err := os.WriteFile(editor, []byte("#!/bin/sh\necho 'my hard work' >> \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EDITOR", editor)
	t.Setenv("TMPDIR", dir)
	left := func() []string {
		l, _ := filepath.Glob(filepath.Join(dir, "vgw-candidate-*"))
		return l
	}
	refuse = "line 3: did not find expected key"
	rc, _, errs := capture(t, "", "edit")
	kept := left()
	if rc != 1 || len(kept) != 1 {
		t.Fatalf("exit %d, kept %v\n%s", rc, kept, errs)
	}
	if b, _ := os.ReadFile(kept[0]); !strings.Contains(string(b), "my hard work") {
		t.Errorf("the file holds %q", b)
	}
	if fi, _ := os.Stat(kept[0]); fi.Mode().Perm() != 0o600 {
		t.Errorf("readable by others: %v", fi.Mode())
	}
	if !strings.Contains(errs, refuse) || !strings.Contains(errs, "vgw load "+kept[0]) {
		t.Errorf("said:\n%s", errs)
	}
	os.Remove(kept[0])
	// Somebody else changed the candidate meanwhile (F50, D363): what the
	// text was made from is said, and loading it all the same not proposed.
	refuse, outdated = "somebody else changed the configuration meanwhile (alice), so nothing was saved", true
	rc, _, errs = capture(t, "", "edit")
	if kept = left(); rc != 1 || len(kept) != 1 || !strings.Contains(errs, "(alice)") || !strings.Contains(errs, "Run \"vgw edit\" again") || strings.Contains(errs, "vgw load") {
		t.Fatalf("exit %d, kept %v\n%s", rc, kept, errs)
	}
	if last := (*asked)[len(*asked)-1]; last.Op != control.OpLoad || last.Base != 7 {
		t.Errorf("asked with %+v", last)
	}
	os.Remove(kept[0])
	refuse, outdated = "", false
	if rc, _, errs := capture(t, "", "edit"); rc != 0 || len(left()) != 0 {
		t.Errorf("taken: exit %d, left %v\n%s", rc, left(), errs)
	}
}

// A further management interface gets its label at once, and the answer
// says so (D362).
func TestWhenALabelTakesEffect(t *testing.T) {
	vgwdStandIn(t, func(control.Request) control.Response { return control.Response{OK: true} })
	if _, out, _ := capture(t, "", "label", "set", "Mgmt-02", "enp9s0"); strings.Contains(out, "next commit") || !strings.Contains(out, "from now on") {
		t.Errorf("Mgmt-02: %s", out)
	}
	if _, out, _ := capture(t, "", "label", "set", "IN-0003", "enp9s0"); !strings.Contains(out, "next commit") {
		t.Errorf("IN-0003: %s", out)
	}
	for _, l := range strings.Split(usage, "\n") {
		if strings.Contains(l, "vgw label clear") && (strings.Contains(l, "next commit") || !strings.Contains(l, "immediately")) {
			t.Errorf("the usage text: %s", l)
		}
	}
}

// A bundle takes the place of all this gateway is: it is asked first, and
// a script says --yes (D362).
func TestBundleImportAsks(t *testing.T) {
	asked := vgwdStandIn(t, func(control.Request) control.Response { return control.Response{OK: true} })
	if rc, _, errs := capture(t, "the passphrase\n", "bundle", "import", "/root/gw.bundle"); rc != 1 || len(*asked) != 0 || !strings.Contains(errs, "--yes") {
		t.Errorf("without a word: exit %d, asked %d\n%s", rc, len(*asked), errs)
	}
	if rc, _, errs := capture(t, "the passphrase\n", "bundle", "import", "/root/gw.bundle", "--yes"); rc != 0 || len(*asked) != 1 || (*asked)[0].Text != "the passphrase" {
		t.Errorf("with --yes: exit %d, %+v\n%s", rc, *asked, errs)
	}
	if rc, _, _ := capture(t, "", "bundle", "show", "/root/gw.bundle", "--yes"); rc != 2 {
		t.Errorf("show has no --yes: exit %d", rc)
	}
}

// The troubleshooting tools refuse an option of another tool, and take an
// instance in small letters, as "vgw show routes" does (D362).
func TestDiagOptions(t *testing.T) {
	asked := vgwdStandIn(t, func(control.Request) control.Response { return control.Response{OK: true, Diag: &control.Diag{}} })
	for _, c := range [][]string{
		{"ping", "--filter", "port 80", "192.0.2.1"}, {"ping", "--icmp", "192.0.2.1"}, {"traceroute", "--count", "3", "192.0.2.1"},
		{"route-lookup", "--df", "192.0.2.1"}, {"show", "arp", "--lines", "5"}, {"show", "ike-log", "site-b", "--size", "9"},
		{"show", "audit-log", "--all"}, {"capture", "--interface", "OUT-0001", "--lines", "4"}, {"show", "ike-log", "--interface", "OUT-0001", "--all"},
	} {
		if rc, _, errs := capture(t, "", c...); rc != 2 || len(*asked) != 0 {
			t.Errorf("%q: exit %d, asked %d\n%.200s", c, rc, len(*asked), errs)
		}
	}
	for typed, want := range map[string]string{"vr-01": "VR-01", "out-0001": "OUT-0001", "management": control.DiagManagement, "VR-02": "VR-02"} {
		*asked = nil
		if _, _, errs := capture(t, "", "ping", "--instance", typed, "--other", "192.0.2.1"); len(*asked) != 1 || (*asked)[0].Diag.Instance != want {
			t.Errorf("%s: %+v\n%.200s", typed, *asked, errs)
		}
	}
}
