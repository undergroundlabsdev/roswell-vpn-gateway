// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/osupdate"
)

// The updates are installed by a service of their own (D374), outside
// vgwd's AppArmor profile, as Debian's apt-daily-upgrade.service is. Nothing
// starts it at boot; vgwd starts it. vgwd's profile does not grow: it runs
// systemctl, as before, and neither apt's upgrade nor vgw-init.
func TestUpdatesRunInAServiceOfTheirOwn(t *testing.T) {
	read := func(p string) string {
		t.Helper()
		b, err := os.ReadFile("../../packaging/" + p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	unit := read("roswell-update.service")
	for _, want := range []string{"\nType=oneshot\n", "\nExecStart=/usr/sbin/vgw-init update\n", "\nKillMode=process\n", "\nAfter=network-online.target\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("the unit lacks %q", strings.TrimSpace(want))
		}
	}
	if strings.Contains(unit, "[Install]") {
		t.Error("the unit can be enabled: only vgwd starts it")
	}
	pkg := read("roswell-vpn-gateway.yaml")
	for _, want := range []string{"src: packaging/roswell-update.service\n    dst: /usr/lib/systemd/system/roswell-update.service\n",
		"src: packaging/apt/security-only.pref\n    dst: /usr/share/roswell-vpn-gateway/apt-security/security-only.pref\n"} {
		if !strings.Contains(pkg, want) {
			t.Errorf("the package does not ship %q", want)
		}
	}
	vgwd := read("apparmor/roswell-vgwd")
	for _, never := range []string{"vgw-init", "apt-security", "/usr/bin/dpkg Px", "/usr/bin/dpkg mrix,\n  /usr"} {
		if strings.Contains(vgwd, never) {
			t.Errorf("vgwd's profile names %q", never)
		}
	}
	if !strings.Contains(vgwd, "/usr/bin/systemctl mrix,") {
		t.Error("vgwd cannot run systemctl")
	}
}

// fakeVgwd answers the control socket with answer and keeps the requests.
func fakeVgwd(t *testing.T, answer func(control.Request) control.Response) *[]control.Request {
	t.Helper()
	dir := t.TempDir()
	ln, err := net.Listen("unix", filepath.Join(dir, "vgwd.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	asked := &[]control.Request{}
	go control.Serve(ln, func(net.Conn) error { return nil }, func(r control.Request) control.Response {
		mu.Lock()
		*asked = append(*asked, r)
		mu.Unlock()
		return answer(r)
	})
	sockets(t, filepath.Join(dir, "vgwd.sock"), filepath.Join(dir, "none.sock"))
	return asked
}

// runWith runs vgw with this standard input, and gives its output.
func runWith(t *testing.T, stdin string, args ...string) (int, string) {
	t.Helper()
	in, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = in.WriteString(stdin)
	_, _ = in.Seek(0, 0)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldIn, oldOut, oldErr := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = in, w, w
	rc := run(args)
	os.Stdin, os.Stdout, os.Stderr = oldIn, oldOut, oldErr
	w.Close()
	b, _ := io.ReadAll(r)
	return rc, string(b)
}

// "vgw update", "vgw update check", "vgw system restart" and "vgw system
// shutdown" (D374): each asks before it acts, unless --yes, and asks vgwd.
func TestUpdateAndPowerCommands(t *testing.T) {
	asked := fakeVgwd(t, func(r control.Request) control.Response {
		switch r.Op {
		case control.OpUpdates:
			u := &control.Updates{Total: 3, Security: 1, Packages: []string{"libc6", "tzdata", "frr"}, Checked: 1766480000,
				Order: "This gateway installs updates first. gw2 installs its updates when this gateway is back and its tunnels are up.",
				Peer:  &control.PeerUpdates{Name: "gw2"}}
			if r.Sub == "check" {
				return control.Response{OK: true, Text: "The gateway refreshes the package lists now. This can take a few minutes.", Updates: u}
			}
			if r.Sub == "install" {
				u.Run = &osupdate.Run{Phase: osupdate.PhaseStarted, Kind: "all", Follow: true}
			}
			return control.Response{OK: true, Updates: u}
		case control.OpPower:
			return control.Response{OK: true, Text: "The gateway restarts in a few seconds."}
		}
		return control.Response{Error: "unexpected " + r.Op}
	})
	// Not confirmed: nothing is asked but the state.
	rc, out := runWith(t, "n\n", "update")
	if rc != 1 || !strings.Contains(out, "Install 3 update(s) on this gateway now?") || !strings.Contains(out, "gw2") || !strings.Contains(out, "Nothing was installed.") {
		t.Fatalf("not confirmed: %d %s", rc, out)
	}
	for _, r := range *asked {
		if r.Sub == "install" {
			t.Fatal("installed without a yes")
		}
	}
	rc, out = runWith(t, "", "update", "--yes")
	if rc != 0 || !strings.Contains(out, "The update started.") || !strings.Contains(out, "vgw show updates") {
		t.Fatalf("--yes: %d %s", rc, out)
	}
	last := (*asked)[len(*asked)-1]
	if last.Op != control.OpUpdates || last.Sub != "install" {
		t.Fatalf("%+v", last)
	}
	if rc, out = runWith(t, "", "update", "check"); rc != 0 || !strings.Contains(out, "refreshes the package lists") {
		t.Fatalf("check: %d %s", rc, out)
	}
	for _, c := range []struct{ sub, word string }{{"restart", "Restart"}, {"shutdown", "Shut down"}} {
		n := len(*asked)
		rc, out = runWith(t, "no\n", "system", c.sub)
		if rc != 1 || !strings.Contains(out, c.word+" this gateway now?") || !strings.Contains(out, "tunnels") || len(*asked) != n {
			t.Fatalf("%s not confirmed: %d %s", c.sub, rc, out)
		}
		rc, out = runWith(t, "yes\n", "system", c.sub)
		if last = (*asked)[len(*asked)-1]; rc != 0 || last.Op != control.OpPower || last.Sub != c.sub {
			t.Fatalf("%s: %d %s %+v", c.sub, rc, out, last)
		}
		if rc, _ = runWith(t, "", "system", c.sub, "--yes"); rc != 0 {
			t.Fatalf("%s --yes: %d", c.sub, rc)
		}
	}
	if rc, _ = runWith(t, "", "system", "reboot"); rc != 2 {
		t.Fatalf("a wrong word: %d", rc)
	}
	// "vgw show updates" shows the order in the cluster and the last run.
	rc, out = runWith(t, "", "show", "updates")
	if rc != 0 || !strings.Contains(out, "Not installed:           3 package(s), 1 of them security updates") ||
		!strings.Contains(out, "To install them, use: vgw update") || !strings.Contains(out, "This gateway installs updates first.") {
		t.Fatalf("show: %d %s", rc, out)
	}
}

// "vgw show updates" says that the last run restarted the gateway, as the
// web page does (seen in the lab test of D386: the note said only "No
// update was waiting.").
func TestShowUpdatesSaysTheRestart(t *testing.T) {
	at := time.Date(2026, 12, 25, 6, 22, 53, 0, time.Local).Unix()
	fakeVgwd(t, func(r control.Request) control.Response {
		return control.Response{OK: true, Updates: &control.Updates{Run: &osupdate.Run{Phase: osupdate.PhaseDone, Kind: "security", Trigger: "schedule",
			Note: "No update was waiting.", RestartNecessary: true, Restarted: at}}}
	})
	rc, out := runWith(t, "", "show", "updates")
	if rc != 0 || !strings.Contains(out, "Restarted:               "+time.Unix(at, 0).Local().Format("2006-01-02 15:04")) || !strings.Contains(out, "in the update window") {
		t.Fatalf("%d %s", rc, out)
	}
}
