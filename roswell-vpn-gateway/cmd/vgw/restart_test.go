// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"roswell-vpn-gateway/internal/control"
)

// "vgw restart ike" (D340): its words, what it asks vgwd, and the help.
func TestParseRestart(t *testing.T) {
	for _, c := range []struct {
		args     string
		outsides string
		replaced bool
		yes      bool
		bad      bool
	}{
		{args: "ike"},
		{args: "ike OUT-0001", outsides: "OUT-0001"},
		{args: "ike out-0002 --yes OUT-0001 OUT-0002", outsides: "OUT-0002 OUT-0001", yes: true},
		{args: "ike --replaced -y", replaced: true, yes: true},
		{args: "", bad: true},
		{args: "routing", bad: true},
		{args: "ike OUT-1", bad: true},
		{args: "ike VR-OUT-0001", bad: true},
		{args: "ike IN-0001", bad: true},
		{args: "ike --force", bad: true},
	} {
		r, err := parseRestart(strings.Fields(c.args))
		if (err != nil) != c.bad {
			t.Errorf("%q: %v", c.args, err)
			continue
		}
		if c.bad {
			continue
		}
		if strings.Join(r.outsides, " ") != c.outsides || r.replaced != c.replaced || r.yes != c.yes {
			t.Errorf("%q: %+v", c.args, r)
		}
	}
	if q := restartRequest([]string{"OUT-0001", "OUT-0003"}); q.Op != control.OpRestart || q.Sub != control.RestartIKE || q.Name != "OUT-0001 OUT-0003" {
		t.Errorf("%+v", q)
	}
	if q := restartRequest(nil); q.Name != "" {
		t.Errorf("%+v", q)
	}
	if !strings.Contains(usage, "vgw restart ike [OUT-nnnn ...] [--replaced] [--yes]") {
		t.Error("not in vgw --help")
	}
	// With the acts of Maintenance (D392), not with the commands that read.
	if !strings.Contains(usage, "\nMaintenance (") || strings.Index(usage, "vgw restart ike") < strings.Index(usage, "\nMaintenance (") {
		t.Error("not beside vgw show watchdog")
	}
}

// The question says what the restart does to which tunnels; only y or
// yes is a yes.
func TestRestartQuestion(t *testing.T) {
	tunnels := []control.Tunnel{{Name: "site-b", Outside: "OUT-0001"}, {Name: "cp", Outside: "OUT-0001"}, {Name: "lsw", Outside: "OUT-0003"}}
	q := restartQuestion([]string{"OUT-0001"}, tunnels)
	if !strings.Contains(q, "the IKE daemon of OUT-0001. Its VPN Connections (2: cp, site-b) go down and are negotiated again") || !strings.Contains(q, "into the new daemon.") {
		t.Errorf("%s", q)
	}
	if q := restartQuestion(nil, tunnels); !strings.Contains(q, "every IKE daemon") || !strings.Contains(q, "(3: cp, lsw, site-b)") {
		t.Errorf("%s", q)
	}
	if q := restartQuestion(nil, nil); !strings.Contains(q, "Their VPN tunnels go down and are negotiated again") || !strings.Contains(q, "the new daemons.") {
		t.Errorf("%s", q)
	}
	for in, want := range map[string]bool{"y\n": true, "YES\n": true, "\n": false, "n\n": false, "": false, "yes please\n": false} {
		if got := confirmed(strings.NewReader(in)); got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
}

// --replaced finds the IKE daemons whose program or library an upgrade
// changed, by the watchdog's test (D340), reading each running copy
// through the process as root does: a plugin replaced by other content
// counts, one reinstalled with the same content does not, nor another
// service's process.
func TestReplacedIKE(t *testing.T) {
	root := t.TempDir()
	put := func(path, content string) { // as dpkg does: a new inode
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full+".new", []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(full+".new", full); err != nil {
			t.Fatal(err)
		}
	}
	proc := func(pid int, unit string, files ...string) {
		dir := filepath.Join(root, "proc", strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(dir, "map_files"), 0o755); err != nil {
			t.Fatal(err)
		}
		var maps []string
		for i, f := range files {
			fi, err := os.Stat(filepath.Join(root, f))
			if err != nil {
				t.Fatal(err)
			}
			st := fi.Sys().(*syscall.Stat_t)
			lo, hi := 0x7f0000000000+i*0x1000, 0x7f0000000000+(i+1)*0x1000
			maps = append(maps, fmt.Sprintf("%x-%x r-xp 00000000 %02x:%02x %d %s", lo, hi, unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev)), st.Ino, f))
			b, _ := os.ReadFile(filepath.Join(root, f))
			if err := os.WriteFile(filepath.Join(dir, "map_files", fmt.Sprintf("%x-%x", lo, hi)), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		files2 := map[string]string{"cgroup": "0::/system.slice/" + unit + "/vrf/VR-OUT-01\n", "maps": strings.Join(maps, "\n") + "\n"}
		for n, text := range files2 {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(files[0], filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	charon := "/usr/sbin/charon-systemd"
	p := func(n int) string { return fmt.Sprintf("/usr/lib/ipsec/plugins/libstrongswan-p%d.so", n) }
	put(charon, "6.2.0")
	for n := 1; n <= 3; n++ {
		put(p(n), "6.2.0")
	}
	proc(10, "roswell-ike-VR-OUT-0001.service", charon, p(1))
	proc(11, "roswell-ike-VR-OUT-0002.service", charon, p(2))
	proc(12, "roswell-ike-VR-OUT-0003.service", charon, p(3))
	proc(13, "frr.service", "/usr/lib/ipsec/plugins/libstrongswan-p1.so")
	put(p(1), "6.2.1")
	put(p(2), "6.2.0") // apt-get install --reinstall
	got := replacedIKE(root)
	if len(got) != 1 || got["OUT-0001"] != p(1) {
		t.Errorf("%v", got)
	}
	put(charon, "6.2.1")
	if got := replacedIKE(root); len(got) != 3 || got["OUT-0002"] != charon {
		t.Errorf("%v", got)
	}
}
