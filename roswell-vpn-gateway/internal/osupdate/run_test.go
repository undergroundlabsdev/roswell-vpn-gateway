// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package osupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const simulation = `Reading package lists...
Calculating upgrade...
Inst libc6 [2.41-12+deb13u5] (2.41-12+deb13u6 Debian-Security:13/stable-security [amd64])
Inst linux-image-6.12.122+deb13-amd64 (6.12.122-1 Debian-Security:13/stable-security [amd64])
Inst roswell-vpn-gateway [1.12.3-1] (1.13.0-1 Roswell VPN Gateway:trixie [amd64])
Conf libc6 (2.41-12+deb13u6 Debian-Security:13/stable-security [amd64])
`

type fakeMachine struct {
	t    *testing.T
	m    Machine
	ran  []string
	env  []string
	fail string // the command that fails: "update", "upgrade" or "purge"
	// autoremove is what apt would remove by itself (the answer to the
	// simulation of an autoremove).
	autoremove string
	rebooted   bool
	now        time.Time
}

func newFake(t *testing.T) *fakeMachine {
	f := &fakeMachine{t: t, now: time.Date(2026, 12, 23, 3, 31, 0, 0, time.Local)}
	root := t.TempDir()
	for _, d := range []string{"proc/sys/kernel/random", "run", "var/lib/roswell"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(root, "proc/sys/kernel/osrelease"), "6.12.119+deb13-amd64\n")
	write(t, filepath.Join(root, "proc/sys/kernel/random/boot_id"), "boot-1\n")
	f.m = Machine{Root: root, StateDir: filepath.Join(root, "var/lib/roswell"), Now: func() time.Time { return f.now },
		Exec: func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
			line := name + " " + strings.Join(args, " ")
			f.ran = append(f.ran, line)
			f.env = env
			switch {
			case strings.Contains(line, " update") && f.fail == "update":
				return []byte("Err:1 http://deb.debian.org/debian trixie InRelease\nE: Some index files failed to download.\n"), errors.New("exit status 100")
			case strings.Contains(line, " autoremove"):
				return []byte(f.autoremove), nil
			case strings.Contains(line, " purge ") && f.fail == "purge":
				return []byte("dpkg: error processing package linux-image-6.12.107+deb13-amd64 (--purge):\nE: Sub-process /usr/bin/dpkg returned an error code (1)\n"), errors.New("exit status 100")
			case strings.Contains(line, " -s "):
				return []byte(simulation), nil
			case strings.HasSuffix(line, "upgrade --with-new-pkgs") && f.fail == "upgrade":
				return []byte("Setting up libc6 ...\ndpkg: error processing package frr (--configure):\nE: Sub-process /usr/bin/dpkg returned an error code (1)\n"), errors.New("exit status 100")
			}
			return []byte("Unpacking libc6 ...\nSetting up libc6 ...\n"), nil
		},
		Reboot: func() error { f.rebooted = true; return nil }}
	return f
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *fakeMachine) ask(r Run) {
	f.t.Helper()
	r.Phase, r.Asked = PhaseStarted, f.now.Unix()
	if err := SaveRun(f.m.StateDir, &r); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeMachine) last() *Run {
	f.t.Helper()
	r, err := LoadRun(f.m.StateDir)
	if err != nil || r == nil {
		f.t.Fatalf("no run: %v", err)
	}
	return r
}

// The service runs only what vgwd asked for, and only once.
func TestTheServiceRunsOnlyWhatWasAsked(t *testing.T) {
	f := newFake(t)
	if err := Execute(context.Background(), f.m); err != nil || len(f.ran) != 0 {
		t.Fatalf("nothing asked: %v %v", err, f.ran)
	}
	f.ask(Run{ID: 1, Trigger: TriggerManual, Kind: KindAll, By: "alice"})
	if err := Execute(context.Background(), f.m); err != nil {
		t.Fatal(err)
	}
	r := f.last()
	if r.Phase != PhaseDone || r.Start == 0 || r.End == 0 || r.By != "alice" || r.Boot != "boot-1" {
		t.Fatalf("%+v", r)
	}
	if strings.Join(r.Installed, "; ") != "libc6 2.41-12+deb13u5 -> 2.41-12+deb13u6; linux-image-6.12.122+deb13-amd64 (new) 6.12.122-1; roswell-vpn-gateway 1.12.3-1 -> 1.13.0-1" {
		t.Fatalf("installed: %q", r.Installed)
	}
	n := len(f.ran)
	if err := Execute(context.Background(), f.m); err != nil || len(f.ran) != n {
		t.Fatalf("a run was done two times: %v", f.ran[n:])
	}
	// The commands: refresh, look, install, then look for old kernels and
	// empty the package cache (D388). Never a question, the admin's changed
	// files kept. Nothing is removed here: apt has no old kernel to remove.
	want := []string{"apt-get update -q", "apt-get -s -q upgrade --with-new-pkgs",
		"apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=600 upgrade --with-new-pkgs",
		"apt-get -s -q autoremove", "apt-get clean"}
	if strings.Join(f.ran, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ran:\n%s", strings.Join(f.ran, "\n"))
	}
	if env := strings.Join(f.env, " "); !strings.Contains(env, "DEBIAN_FRONTEND=noninteractive") || !strings.Contains(env, "APT_LISTCHANGES_FRONTEND=none") {
		t.Fatalf("env: %s", env)
	}
	if b, err := os.ReadFile(filepath.Join(f.m.StateDir, Dir, LogFile)); err != nil || !strings.Contains(string(b), "Setting up libc6") {
		t.Fatalf("the log: %v %q", err, b)
	}
}

// Security updates only: the same commands with the product's preferences,
// which leave every other repository out (D374).
func TestSecurityUpdatesOnly(t *testing.T) {
	f := newFake(t)
	f.ask(Run{ID: 2, Trigger: TriggerSchedule, Kind: KindSecurity})
	if err := Execute(context.Background(), f.m); err != nil {
		t.Fatal(err)
	}
	pin := "-o Dir::Etc::Preferences=/dev/null -o Dir::Etc::PreferencesParts=" + SecurityPrefs
	if len(f.ran) != 5 || strings.Contains(f.ran[0], pin) || !strings.Contains(f.ran[1], pin) || !strings.Contains(f.ran[2], pin) {
		t.Fatalf("ran:\n%s", strings.Join(f.ran, "\n"))
	}
	// The file the package ships says so.
	b, err := os.ReadFile("../../packaging/apt/security-only.pref")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Pin: release l=Debian-Security\nPin-Priority: 500", "Pin: release l=Roswell VPN Gateway\nPin-Priority: 500",
		"Pin: release a=now\nPin-Priority: 100", "Pin: release *\nPin-Priority: -1"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the preferences lack %q", want)
		}
	}
	if strings.Index(string(b), "Pin: release *") < strings.Index(string(b), "a=now") {
		t.Error("the first pin that matches counts: the installed versions must come before the rest")
	}
}

// A failure is kept with its reason and the last lines of apt's output.
func TestAFailedUpdateIsKept(t *testing.T) {
	for _, step := range []string{"update", "upgrade"} {
		f := newFake(t)
		f.fail = step
		f.ask(Run{ID: 3, Trigger: TriggerManual, Kind: KindAll})
		if err := Execute(context.Background(), f.m); err == nil {
			t.Fatalf("%s: no error", step)
		}
		r := f.last()
		if r.Phase != PhaseFailed || r.Error == "" || len(r.Output) == 0 || r.End == 0 {
			t.Fatalf("%s: %+v", step, r)
		}
		if step == "update" && (len(f.ran) != 1 || !strings.Contains(r.Error, "package lists")) {
			t.Fatalf("an update without lists went on: %v %q", f.ran, r.Error)
		}
		if step == "upgrade" && !strings.Contains(r.Error, "Sub-process /usr/bin/dpkg returned an error code") {
			t.Fatalf("%q", r.Error)
		}
		if f.rebooted {
			t.Fatal("restarted after a failure")
		}
		// D388: a system that apt could not update is left as it is.
		if all := strings.Join(f.ran, "\n"); strings.Contains(all, "autoremove") || strings.Contains(all, "purge") || strings.Contains(all, "clean") {
			t.Fatalf("%s: removed or cleaned after a failure:\n%s", step, all)
		}
	}
}

// Nothing to install: done, without the upgrade. The old kernels and the
// package cache are looked at all the same (D388): a gateway that comes
// from an earlier release has them.
func TestNothingToInstall(t *testing.T) {
	f := newFake(t)
	exec := f.m.Exec
	f.m.Exec = func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "-s ") {
			f.ran = append(f.ran, name+" "+strings.Join(args, " "))
			return []byte("Reading package lists...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"), nil
		}
		return exec(ctx, env, name, args...)
	}
	f.ask(Run{ID: 4, Trigger: TriggerSchedule, Kind: KindSecurity})
	if err := Execute(context.Background(), f.m); err != nil {
		t.Fatal(err)
	}
	if r := f.last(); r.Phase != PhaseDone || len(r.Installed) != 0 || len(f.ran) != 4 || f.ran[2] != "apt-get -s -q autoremove" || f.ran[3] != "apt-get clean" {
		t.Fatalf("%+v %v", r, f.ran)
	}
}

// What apt would remove by itself on a gateway with old kernels: two
// kernels, the headers of one, and a library that nothing needs.
const autoremoveOutput = `Reading package lists...
Building dependency tree...
Reading state information...
The following packages will be REMOVED:
  liblua5.3-0 linux-headers-6.12.107+deb13-amd64 linux-image-6.12.107+deb13-amd64
  linux-image-6.12.116+deb13-amd64
0 upgraded, 0 newly installed, 4 to remove and 0 not upgraded.
Remv liblua5.3-0 [5.3.6-2+b4]
Remv linux-headers-6.12.107+deb13-amd64 [6.12.107-1]
Remv linux-image-6.12.107+deb13-amd64 [6.12.107-1]
Remv linux-image-6.12.116+deb13-amd64 [6.12.116-1]
`

// D388: an update never removed a kernel, so each kernel update of Debian
// added one, until /boot was full and the next kernel update failed. After
// an update the gateway removes the kernels that apt no longer keeps, and
// only those: no other package that apt could remove. Then it empties the
// package cache.
func TestAnUpdateRemovesTheOldKernels(t *testing.T) {
	f := newFake(t)
	f.autoremove = autoremoveOutput
	f.ask(Run{ID: 20, Trigger: TriggerSchedule, Kind: KindSecurity})
	if err := Execute(context.Background(), f.m); err != nil {
		t.Fatal(err)
	}
	want := []string{"apt-get -s -q autoremove",
		"apt-get -y -q -o DPkg::Lock::Timeout=600 purge linux-headers-6.12.107+deb13-amd64 linux-image-6.12.107+deb13-amd64 linux-image-6.12.116+deb13-amd64",
		"apt-get clean"}
	if len(f.ran) != 6 || strings.Join(f.ran[3:], "\n") != strings.Join(want, "\n") {
		t.Fatalf("ran:\n%s", strings.Join(f.ran, "\n"))
	}
	r := f.last()
	if r.Phase != PhaseDone || len(r.Installed) != 3 {
		t.Fatalf("%+v", r)
	}
	if strings.Join(r.Removed, " ") != "linux-headers-6.12.107+deb13-amd64 linux-image-6.12.107+deb13-amd64 linux-image-6.12.116+deb13-amd64" {
		t.Fatalf("removed: %q", r.Removed)
	}
}

// D388: the kernel that runs is never removed, whatever apt says. (apt
// keeps it; this is a second look.)
func TestTheKernelThatRunsIsNeverRemoved(t *testing.T) {
	f := newFake(t)
	// The fake machine runs 6.12.119+deb13-amd64.
	f.autoremove = "Remv linux-image-6.12.119+deb13-amd64 [6.12.119-1]\nRemv linux-headers-6.12.119+deb13-amd64 [6.12.119-1]\nRemv linux-image-6.12.107+deb13-amd64 [6.12.107-1]\n"
	f.ask(Run{ID: 21, Trigger: TriggerManual, Kind: KindAll})
	if err := Execute(context.Background(), f.m); err != nil {
		t.Fatal(err)
	}
	if got := f.ran[4]; got != "apt-get -y -q -o DPkg::Lock::Timeout=600 purge linux-image-6.12.107+deb13-amd64" {
		t.Fatalf("ran: %s", got)
	}
	// Only the kernel that runs is in the list: nothing to remove.
	f = newFake(t)
	f.autoremove = "Remv linux-image-6.12.119+deb13-amd64 [6.12.119-1]\n"
	f.ask(Run{ID: 22, Trigger: TriggerManual, Kind: KindAll})
	if err := Execute(context.Background(), f.m); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(f.ran, "\n"); strings.Contains(all, "purge") || len(f.last().Removed) != 0 {
		t.Fatalf("ran:\n%s", all)
	}
}

// D388: a gateway that cannot tell which kernel runs removes none.
func TestNoKernelIsRemovedWhenTheRunningOneIsNotKnown(t *testing.T) {
	f := newFake(t)
	f.autoremove = autoremoveOutput
	if err := os.Remove(filepath.Join(f.m.Root, "proc/sys/kernel/osrelease")); err != nil {
		t.Fatal(err)
	}
	f.ask(Run{ID: 25, Trigger: TriggerManual, Kind: KindAll})
	if err := Execute(context.Background(), f.m); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(f.ran, "\n"); strings.Contains(all, "purge") || !strings.HasSuffix(all, "\napt-get clean") {
		t.Fatalf("ran:\n%s", all)
	}
}

// D388: when the old kernels cannot be removed, the update is done all the
// same: its packages are installed. The run says so, and the cache is
// emptied.
func TestARemovalThatFailsDoesNotFailTheUpdate(t *testing.T) {
	f := newFake(t)
	f.autoremove, f.fail = autoremoveOutput, "purge"
	f.ask(Run{ID: 23, Trigger: TriggerManual, Kind: KindAll})
	if err := Execute(context.Background(), f.m); err != nil {
		t.Fatal(err)
	}
	r := f.last()
	if r.Phase != PhaseDone || r.Error != "" || len(r.Installed) != 3 || len(r.Removed) != 0 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.Note, "The old kernels could not be removed") || !strings.Contains(r.Note, "Sub-process /usr/bin/dpkg returned an error code") {
		t.Fatalf("note: %q", r.Note)
	}
	if f.ran[len(f.ran)-1] != "apt-get clean" {
		t.Fatalf("ran:\n%s", strings.Join(f.ran, "\n"))
	}
}

// D388: as the installation (D386), the removal is not stopped with the
// service: dpkg must not stop half way.
func TestTheRemovalIsNeverKilled(t *testing.T) {
	f := newFake(t)
	f.autoremove = autoremoveOutput
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	exec := f.m.Exec
	var after []string
	f.m.Exec = func(c context.Context, env []string, name string, args ...string) ([]byte, error) {
		line := strings.Join(args, " ")
		if strings.HasSuffix(line, "upgrade --with-new-pkgs") && args[0] == "-y" {
			cancel()
		}
		if strings.Contains(line, "autoremove") || strings.Contains(line, "purge") || line == "clean" {
			_, deadline := c.Deadline()
			after = append(after, fmt.Sprintf("%s: deadline %v, ended %v", args[len(args)-1], deadline, c.Err()))
		}
		return exec(c, env, name, args...)
	}
	f.ask(Run{ID: 24, Trigger: TriggerManual, Kind: KindAll})
	if err := Execute(ctx, f.m); err != nil {
		t.Fatal(err)
	}
	want := "autoremove: deadline false, ended <nil>; linux-image-6.12.116+deb13-amd64: deadline false, ended <nil>; clean: deadline false, ended <nil>"
	if strings.Join(after, "; ") != want {
		t.Fatalf("%s", strings.Join(after, "; "))
	}
}

// After an update that makes a restart necessary (a new kernel, a library
// that runs processes use), the gateway restarts only when the run may, and
// in the update window (D374).
func TestRestartInTheWindowWhenNecessary(t *testing.T) {
	kernel := func(f *fakeMachine) {
		if err := os.Symlink("boot/vmlinuz-6.12.122+deb13-amd64", filepath.Join(f.m.Root, "vmlinuz")); err != nil {
			t.Fatal(err)
		}
	}
	library := func(f *fakeMachine) {
		write(t, filepath.Join(f.m.Root, "proc/812/maps"), "7f00-7f10 r-xp 00000000 fe:01 1234 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n")
	}
	none := func(f *fakeMachine) {
		write(t, filepath.Join(f.m.Root, "proc/812/maps"), "7f00-7f10 r-xp 00000000 fe:01 1234 /usr/lib/x86_64-linux-gnu/libssl.so.3\n7f20-7f30 rw-s 00000000 00:01 77 /memfd:x (deleted)\n")
		if err := os.Symlink("boot/vmlinuz-6.12.119+deb13-amd64", filepath.Join(f.m.Root, "vmlinuz")); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name    string
		setup   func(*fakeMachine)
		restart bool
		window  time.Duration
		phase   string
		reboot  bool
	}{
		{"a new kernel, may restart", kernel, true, time.Hour, PhaseRestarting, true},
		{"a library in use, may restart", library, true, time.Hour, PhaseRestarting, true},
		{"a new kernel, may not restart", kernel, false, time.Hour, PhaseDone, false},
		{"a new kernel, after the window", kernel, true, -time.Minute, PhaseDone, false},
		{"nothing necessary", none, true, time.Hour, PhaseDone, false},
	} {
		f := newFake(t)
		c.setup(f)
		f.ask(Run{ID: 5, Trigger: TriggerSchedule, Kind: KindSecurity, Restart: c.restart, WindowEnd: f.now.Add(c.window).Unix()})
		if err := Execute(context.Background(), f.m); err != nil {
			t.Fatal(err)
		}
		r := f.last()
		if r.Phase != c.phase || f.rebooted != c.reboot || r.RestartNecessary != (c.phase == PhaseRestarting || c.name != "nothing necessary") {
			t.Errorf("%s: %+v rebooted %v", c.name, r, f.rebooted)
		}
		_, err := os.Stat(filepath.Join(f.m.Root, "run/reboot-required"))
		if (err == nil) != r.RestartNecessary {
			t.Errorf("%s: /run/reboot-required %v, necessary %v", c.name, err, r.RestartNecessary)
		}
	}
}

// What vgwd finds at its start: a run the service did not finish, or the
// gateway back from the restart of an update.
func TestARunIsSettledAfterARestart(t *testing.T) {
	now := time.Date(2026, 12, 23, 4, 0, 0, 0, time.Local)
	r := &Run{Phase: PhaseRestarting, Boot: "boot-1", End: now.Add(-5 * time.Minute).Unix()}
	if r.Settle(now, "boot-1", true) || r.Phase != PhaseRestarting {
		t.Fatalf("the same boot, the service still at work: %+v", r)
	}
	if !r.Settle(now, "boot-2", false) || r.Phase != PhaseDone || r.Restarted != now.Unix() {
		t.Fatalf("after the restart: %+v", r)
	}
	// The restart did not take place: the update is done, and says so.
	q := &Run{Phase: PhaseRestarting, Boot: "boot-1", End: now.Add(-15 * time.Minute).Unix(), RestartNecessary: true}
	if !q.Settle(now, "boot-1", false) || q.Phase != PhaseDone || q.Restarted != 0 || !strings.Contains(q.Note, "did not restart") {
		t.Fatalf("no restart: %+v", q)
	}
	// The service ended and the run says it runs: it stopped on the way.
	s := &Run{Phase: PhaseRunning, Boot: "", Asked: now.Add(-time.Hour).Unix(), Start: now.Add(-time.Hour).Unix()}
	if !s.Settle(now, "boot-2", false) || s.Phase != PhaseFailed || !strings.Contains(s.Error, "stopped before") {
		t.Fatalf("stopped: %+v", s)
	}
	// Asked, and the service never took it up.
	a := &Run{Phase: PhaseStarted, Asked: now.Add(-5 * time.Minute).Unix()}
	if !a.Settle(now, "boot-2", false) || a.Phase != PhaseFailed || !strings.Contains(a.Error, "did not start") {
		t.Fatalf("not started: %+v", a)
	}
	// Asked a moment ago: the service starts it soon.
	b := &Run{Phase: PhaseStarted, Asked: now.Add(-10 * time.Second).Unix()}
	if b.Settle(now, "boot-2", false) || b.Phase != PhaseStarted {
		t.Fatalf("just asked: %+v", b)
	}
	// Running while the service runs: nothing changes.
	c := &Run{Phase: PhaseRunning, Start: now.Unix()}
	if c.Settle(now, "boot-2", true) || c.Phase != PhaseRunning {
		t.Fatalf("running: %+v", c)
	}
}

// D386: vgwd's own refresh of the package lists (Check Now, the daily count)
// holds the lock of the lists for a time. The service waits for it and
// tries again; it does not fail. It stops after some tries.
func TestTheServiceWaitsForTheListsLock(t *testing.T) {
	for _, locked := range []int{2, 1000} {
		f := newFake(t)
		exec := f.m.Exec
		left := locked
		var waits []time.Duration
		f.m.Wait = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
		f.m.Exec = func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
			if args[0] == "update" && left > 0 {
				left--
				f.ran = append(f.ran, name+" "+strings.Join(args, " "))
				return []byte("Reading package lists...\nE: Could not get lock /var/lib/apt/lists/lock. It is held by process 4242 (apt-get)\nE: Unable to lock directory /var/lib/apt/lists/\n"), errors.New("exit status 100")
			}
			return exec(ctx, env, name, args...)
		}
		f.ask(Run{ID: 6, Trigger: TriggerSchedule, Kind: KindSecurity})
		err := Execute(context.Background(), f.m)
		r := f.last()
		if locked == 2 {
			if err != nil || r.Phase != PhaseDone || len(waits) != 2 || len(f.ran) != 7 || f.ran[2] != "apt-get update -q" {
				t.Fatalf("locked two times: %v %+v %v %v", err, r, waits, f.ran)
			}
			continue
		}
		if err == nil || r.Phase != PhaseFailed || !strings.Contains(r.Error, "Unable to lock directory /var/lib/apt/lists/") || len(waits) != listsLockTries-1 || len(f.ran) != listsLockTries {
			t.Fatalf("always locked: %v %+v %d waits %d runs", err, r, len(waits), len(f.ran))
		}
	}
}

// D386: nothing kills apt and dpkg in the middle of the installation: no
// time limit, and not the end of the service's context. An installation
// that takes very long is said in the run. The unit has no time limit
// either: at its end systemd would stop vgw-init, and the run would show
// as failed while dpkg continues.
func TestTheInstallationIsNeverKilled(t *testing.T) {
	f := newFake(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	exec := f.m.Exec
	var deadline bool
	var ended error
	f.m.Exec = func(c context.Context, env []string, name string, args ...string) ([]byte, error) {
		if args[0] == "-y" {
			cancel()
			_, deadline = c.Deadline()
			ended = c.Err()
			f.now = f.now.Add(100 * time.Minute)
		}
		return exec(c, env, name, args...)
	}
	f.ask(Run{ID: 9, Trigger: TriggerManual, Kind: KindAll})
	if err := Execute(ctx, f.m); err != nil {
		t.Fatal(err)
	}
	if deadline || ended != nil {
		t.Fatalf("the installation can be stopped: deadline %v, %v", deadline, ended)
	}
	if r := f.last(); r.Phase != PhaseDone || !strings.Contains(r.Note, "more than 90 minutes") {
		t.Fatalf("%+v", r)
	}
	b, err := os.ReadFile("../../packaging/roswell-update.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\nTimeoutStartSec=infinity\n") {
		t.Error("the unit stops the service after a time")
	}
}

// D386: output.log keeps apt's output of the last run and of the run
// before it, not of every run since the installation.
func TestTheLogKeepsTwoRuns(t *testing.T) {
	f := newFake(t)
	log := filepath.Join(f.m.StateDir, Dir, LogFile)
	write(t, log, strings.Repeat("old output\n", 1000))
	exec := f.m.Exec
	run := 0
	f.m.Exec = func(c context.Context, env []string, name string, args ...string) ([]byte, error) {
		out, err := exec(c, env, name, args...)
		return append([]byte(fmt.Sprintf("run %d\n", run)), out...), err
	}
	for run = 1; run <= 2; run++ {
		f.ask(Run{ID: int64(run), Trigger: TriggerManual, Kind: KindAll})
		if err := Execute(context.Background(), f.m); err != nil {
			t.Fatal(err)
		}
	}
	now, err := os.ReadFile(log)
	if err != nil || strings.Contains(string(now), "run 1") || !strings.Contains(string(now), "run 2") {
		t.Fatalf("the last run: %v %q", err, now)
	}
	before, err := os.ReadFile(log + ".1")
	if err != nil || strings.Contains(string(before), "old output") || !strings.Contains(string(before), "run 1") {
		t.Fatalf("the run before: %v %.200q", err, before)
	}
}

// The last lines of apt that a run keeps leave out dpkg's progress
// ("(Reading database ... 45%"), which filled them (lab test of D386).
func TestTheLastLinesLeaveOutTheProgress(t *testing.T) {
	f := newFake(t)
	var r Run
	keepOutput(f.m, &r, []byte("Unpacking roswell-vpn-gateway (1.13.1-1) over (1.13.0-1) ...\n(Reading database ... \r(Reading database ... 5%\r(Reading database ... 100%\r(Reading database ... 31337 files and directories currently installed.)\nSetting up roswell-vpn-gateway (1.13.1-1) ...\n"))
	if strings.Join(r.Output, "|") != "Unpacking roswell-vpn-gateway (1.13.1-1) over (1.13.0-1) ...|(Reading database ... 31337 files and directories currently installed.)|Setting up roswell-vpn-gateway (1.13.1-1) ..." {
		t.Errorf("%q", r.Output)
	}
}
