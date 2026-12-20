// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Since when somebody is connected, through sudo, which takes the sign of
// SSH out of the environment and starts a session of its own: "sudo vgw
// confirm" over the connection of the commit was taken for the console
// (D362).
func TestLoginStart(t *testing.T) {
	const pts, console, serial, hvc = 136 << 8, 4<<8 | 1, 4<<8 | 64, 229 << 8
	type proc struct {
		pid, parent int
		name        string
		tty, start  int
	}
	const boot = 1700000000
	at := func(ticks int64) int64 { return (boot-1)*1e9 + ticks*1e7 }
	for what, c := range map[string]struct {
		procs []proc
		want  int64
	}{
		"SSH, sudo, vgw": {[]proc{{10, 1, "sshd", 0, 50}, {20, 10, "sshd-session", 0, 1000}, {21, 20, "sshd-session", 0, 1001}, {22, 21, "bash", pts, 1002},
			{30, 22, "sudo", pts, 90000}, {31, 30, "sudo", pts + 1, 90001}, {32, 31, "vgw", pts + 1, 90002}}, at(1000)},
		"SSH, a command, OpenSSH before 9.8": {[]proc{{10, 1, "sshd", 0, 50}, {20, 10, "sshd", 0, 2000}, {32, 20, "vgw", 0, 2003}}, at(2000)},
		"the screen, sudo":                   {[]proc{{11, 1, "login", console, 60}, {22, 11, "bash", console, 61}, {31, 22, "sudo", console, 90000}, {32, 31, "vgw", pts, 90001}}, 0},
		"a serial console":                   {[]proc{{11, 1, "login", serial, 60}, {32, 11, "vgw", serial, 61}}, 0},
		"a hypervisor's":                     {[]proc{{11, 1, "login", hvc, 60}, {32, 11, "vgw", hvc, 61}}, 0},
		"tmux, its connection gone":          {[]proc{{15, 1, "tmux: server", 0, 70}, {22, 15, "bash", pts, 71}, {32, 22, "vgw", pts, 80}}, 1},
		"a name with brackets":               {[]proc{{11, 1, "a) S 1 (b", serial, 60}, {32, 11, "vgw", 0, 61}}, 0},
		"a parent that is gone":              {[]proc{{32, 31, "vgw", 0, 61}}, 1},
	} {
		l := &Linux{SysRoot: t.TempDir()}
		put := func(name, text string) {
			p := filepath.Join(l.SysRoot, "proc", name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		put("stat", fmt.Sprintf("cpu 1 2 3\nbtime %d\n", boot))
		for _, p := range c.procs {
			put(fmt.Sprintf("%d/stat", p.pid), fmt.Sprintf("%d (%s) S %d %d %d %d -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 %d 1000 100\n", p.pid, p.name, p.parent, p.pid, p.pid, p.tty, p.start))
		}
		if got := l.loginStart(32); got != c.want {
			t.Errorf("%s: %d, want %d", what, got, c.want)
		}
	}
}
