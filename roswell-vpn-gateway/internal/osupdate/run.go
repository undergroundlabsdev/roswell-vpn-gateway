// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package osupdate

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Machine is what a run uses of the machine. Tests replace it.
type Machine struct {
	// Root is "/" on a gateway; StateDir vgwd's state directory.
	Root, StateDir string
	// Exec runs a program with these variables added to its environment,
	// and gives its output, standard output and error together.
	Exec func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
	// Reboot restarts the machine.
	Reboot func() error
	Now    func() time.Time
	// Wait waits for d, or until ctx ends. Nil: a timer.
	Wait func(ctx context.Context, d time.Duration) error
}

// outputLines is how many of apt's last lines a run keeps.
const outputLines = 20

// slowInstall: an installation that takes longer is said in the run. Nothing
// stops it (D386): apt and dpkg stopped half way can leave packages half
// installed, which is worse than a slow update.
const slowInstall = 90 * time.Minute

// The lock of the package lists: vgwd's own refresh (Check Now, the daily
// count) can hold it when a run starts. The run tries again this many
// times, with this time between two tries (D386); vgwd's refresh stops
// after 3 minutes.
const (
	listsLockTries = 10
	listsLockWait  = 30 * time.Second
)

// aptEnv: apt and dpkg ask nothing and show no pager, and services that a
// package restarts are restarted without a question.
var aptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "NEEDRESTART_MODE=a", "LC_ALL=C.UTF-8"}

// kindArgs are apt's options for what a run installs: for security updates
// only, the product's preferences in place of all others (D374).
func kindArgs(kind string) []string {
	if kind == KindAll {
		return nil
	}
	return []string{"-o", "Dir::Etc::Preferences=/dev/null", "-o", "Dir::Etc::PreferencesParts=" + SecurityPrefs}
}

// Execute does the run that vgwd asked for, if there is one: it refreshes
// the package lists, installs what the run's kind allows, and restarts the
// gateway when that is necessary and the run may. Only one runs at a time.
func Execute(ctx context.Context, m Machine) error {
	if err := os.MkdirAll(filepath.Join(m.StateDir, Dir), 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(path(m.StateDir, lockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("an update runs already")
	}
	r, err := LoadRun(m.StateDir)
	if err != nil {
		return err
	}
	if r == nil || r.Phase != PhaseStarted {
		fmt.Println("No update was asked for. Nothing to do.")
		return nil
	}
	r.Phase, r.Start = PhaseRunning, m.Now().Unix()
	if err := SaveRun(m.StateDir, r); err != nil {
		return err
	}
	// D386: output.log has apt's output of this run; that of the run before
	// is in output.log.1. The log does not grow with each run.
	if err := os.Rename(path(m.StateDir, LogFile), path(m.StateDir, LogFile)+".1"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Println("The log of the run before could not be kept: " + err.Error())
	}
	fmt.Printf("Installs the %s updates, asked by %s.\n", kindWord(r.Kind), whoOf(r))
	err = install(ctx, m, r)
	if err == nil {
		tidy(ctx, m, r)
	}
	r.End, r.Boot = m.Now().Unix(), readLine(filepath.Join(m.Root, "proc/sys/kernel/random/boot_id"))
	if err != nil {
		r.Phase, r.Error = PhaseFailed, err.Error()
		fmt.Println("The update failed: " + r.Error)
	} else {
		r.Phase = PhaseDone
		fmt.Printf("The update is done: %d package(s) installed.\n", len(r.Installed))
		if why := restartNecessary(m.Root); why != "" {
			r.RestartNecessary = true
			fmt.Println("A restart of the gateway is necessary: " + why + ".")
			// What the Overview and the watchdog look at, until the restart.
			_ = os.WriteFile(filepath.Join(m.Root, "run/reboot-required"), []byte("*** System restart required ***\n"), 0o644)
		}
		if r.RestartNecessary && r.Restart && m.Now().Unix() < r.WindowEnd {
			r.Phase = PhaseRestarting
		}
	}
	if err := SaveRun(m.StateDir, r); err != nil {
		return err
	}
	if r.Phase == PhaseRestarting {
		fmt.Println("The gateway restarts now, in the update window.")
		if rerr := m.Reboot(); rerr != nil {
			fmt.Println("The restart could not start: " + rerr.Error())
			r.Phase, r.Note = PhaseDone, "The gateway could not restart: "+rerr.Error()
			_ = SaveRun(m.StateDir, r)
		}
	}
	if r.Phase == PhaseFailed {
		return errors.New(r.Error)
	}
	return nil
}

func kindWord(kind string) string {
	if kind == KindAll {
		return "waiting"
	}
	return "security"
}

func whoOf(r *Run) string {
	switch {
	case r.Trigger == TriggerSchedule:
		return "the schedule"
	case r.Trigger == TriggerFollow:
		return "the update of " + r.After
	case r.By != "":
		return r.By
	}
	return "an admin"
}

// install refreshes the lists, finds what to install, and installs it.
func install(ctx context.Context, m Machine, r *Run) error {
	out, err := refresh(ctx, m, r)
	if err != nil {
		return fmt.Errorf("the package lists could not be refreshed: %s", lastLine(out, err))
	}
	// What the upgrade installs: a simulation with the same options.
	sim := append(append([]string{"-s", "-q"}, kindArgs(r.Kind)...), "upgrade", "--with-new-pkgs")
	out, err = m.Exec(ctx, aptEnv, "apt-get", sim...)
	if err != nil {
		keepOutput(m, r, out)
		return fmt.Errorf("the gateway could not find the updates: %s", lastLine(out, err))
	}
	plan := planned(string(out))
	if len(plan) == 0 {
		r.Note = "No update was waiting."
		return nil
	}
	if err := SaveRun(m.StateDir, r); err != nil {
		return err
	}
	// D386: no time limit, and not stopped with ctx: a program that
	// Exec runs is killed when its context ends, and dpkg must not stop
	// half way.
	began := m.Now()
	args := append([]string{"-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "-o", "DPkg::Lock::Timeout=600"}, kindArgs(r.Kind)...)
	out, err = m.Exec(context.WithoutCancel(ctx), aptEnv, "apt-get", append(args, "upgrade", "--with-new-pkgs")...)
	keepOutput(m, r, out)
	if m.Now().Sub(began) > slowInstall {
		r.Note = "The installation took more than 90 minutes. Look at journalctl -u " + Unit
	}
	if err != nil {
		return fmt.Errorf("apt could not install the updates: %s", lastLine(out, err))
	}
	r.Installed = plan
	return nil
}

// tidy removes the kernels that apt no longer keeps, and empties the
// package cache (D388). Without it each kernel update of Debian added a
// kernel, until /boot was full and the next kernel update failed. apt
// keeps the kernel that runs and the newest ones. Nothing else that apt
// could remove by itself is removed: an admin can want it. A failure here
// does not fail the update: its packages are installed.
func tidy(ctx context.Context, m Machine, r *Run) {
	// Not stopped with ctx, as the installation (D386): dpkg must not stop
	// half way.
	ctx = context.WithoutCancel(ctx)
	out, err := m.Exec(ctx, aptEnv, "apt-get", "-s", "-q", "autoremove")
	if err != nil {
		fmt.Println("The gateway could not look for old kernels: " + lastLine(out, err))
	} else if old := oldKernels(string(out), readLine(filepath.Join(m.Root, "proc/sys/kernel/osrelease"))); len(old) > 0 {
		fmt.Printf("Removes %d package(s) of old kernels: %s\n", len(old), strings.Join(old, " "))
		out, err = m.Exec(ctx, aptEnv, "apt-get", append([]string{"-y", "-q", "-o", "DPkg::Lock::Timeout=600", "purge"}, old...)...)
		keepOutput(m, r, out)
		if err != nil {
			why := "The old kernels could not be removed: " + lastLine(out, err)
			fmt.Println(why)
			r.Note = strings.TrimSpace(r.Note + " " + why)
		} else {
			r.Removed = old
		}
	}
	if out, err := m.Exec(ctx, aptEnv, "apt-get", "clean"); err != nil {
		fmt.Println("The package cache could not be emptied: " + lastLine(out, err))
	}
}

// oldKernels reads the simulation of an autoremove ("Remv name [version]")
// and gives the packages of kernels in it: images and headers. It gives
// none of the kernel that runs, and none when that kernel is not known.
func oldKernels(out, running string) []string {
	if running == "" {
		return nil
	}
	var list []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "Remv" {
			continue
		}
		if name := f[1]; (strings.HasPrefix(name, "linux-image-") || strings.HasPrefix(name, "linux-headers-")) && !strings.Contains(name, running) {
			list = append(list, name)
		}
	}
	return list
}

// refresh runs apt-get update. When another apt holds the lock of the
// lists (vgwd's own refresh), it waits and tries again (D386).
func refresh(ctx context.Context, m Machine, r *Run) ([]byte, error) {
	wait := m.Wait
	if wait == nil {
		wait = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	for try := 1; ; try++ {
		out, err := m.Exec(ctx, aptEnv, "apt-get", "update", "-q")
		keepOutput(m, r, out)
		if err == nil || try == listsLockTries || !strings.Contains(string(out), "Could not get lock") {
			return out, err
		}
		fmt.Printf("Another program refreshes the package lists. The update tries again in %s.\n", listsLockWait)
		if werr := wait(ctx, listsLockWait); werr != nil {
			return out, err
		}
	}
}

// planned reads a simulation: "Inst name [old] (new origin ...)".
func planned(out string) []string {
	var list []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "Inst" {
			continue
		}
		if strings.HasPrefix(f[2], "[") && len(f) >= 4 {
			list = append(list, f[1]+" "+strings.Trim(f[2], "[]")+" -> "+strings.TrimPrefix(f[3], "("))
		} else {
			list = append(list, f[1]+" (new) "+strings.TrimPrefix(f[2], "("))
		}
	}
	return list
}

// keepOutput adds apt's output to the log of the run and keeps its last
// lines in the run.
func keepOutput(m Machine, r *Run, out []byte) {
	if len(out) == 0 {
		return
	}
	if f, err := os.OpenFile(path(m.StateDir, LogFile), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		_, _ = f.Write(out)
		_ = f.Close()
	}
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(string(out), "\r", "\n"), "\n") {
		// dpkg's progress is left out (D386); its last line, with the
		// number of files, stays.
		if l = strings.TrimSpace(l); l != "" && !(strings.HasPrefix(l, "(Reading database") && !strings.HasSuffix(l, ")")) {
			lines = append(lines, l)
		}
	}
	r.Output = append(r.Output, lines...)
	if len(r.Output) > outputLines {
		r.Output = r.Output[len(r.Output)-outputLines:]
	}
}

func lastLine(out []byte, err error) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); strings.HasPrefix(l, "E:") {
			return l
		}
	}
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		return l
	}
	return err.Error()
}

func readLine(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// restartNecessary says why a restart of the gateway is necessary now, or
// "": the restart file of a package, a kernel that is not the one that
// runs, or a running process that uses a library that an update replaced
// (as the C library or OpenSSL).
func restartNecessary(root string) string {
	if _, err := os.Stat(filepath.Join(root, "run/reboot-required")); err == nil {
		return "an installed package says so"
	}
	if k := KernelPending(root); k != "" {
		return "the kernel " + k + " is installed and does not run yet"
	}
	if replacedLibraries(root) {
		return "running programs use libraries that the update replaced"
	}
	return ""
}

// KernelPending names the kernel that the machine starts next, when it is
// not the one that runs: Debian's link /vmlinuz names it.
func KernelPending(root string) string {
	target, err := os.Readlink(filepath.Join(root, "vmlinuz"))
	if err != nil {
		return ""
	}
	next := strings.TrimPrefix(filepath.Base(target), "vmlinuz-")
	running := readLine(filepath.Join(root, "proc/sys/kernel/osrelease"))
	if running == "" || next == "" || next == running {
		return ""
	}
	return next
}

// replacedLibraries reports whether a process maps a shared library whose
// file was replaced (the kernel marks it "(deleted)").
func replacedLibraries(root string) bool {
	dirs, _ := os.ReadDir(filepath.Join(root, "proc"))
	for _, d := range dirs {
		if d.Name()[0] < '0' || d.Name()[0] > '9' {
			continue
		}
		f, err := os.Open(filepath.Join(root, "proc", d.Name(), "maps"))
		if err != nil {
			continue
		}
		s := bufio.NewScanner(f)
		found := false
		for s.Scan() {
			l := s.Text()
			if strings.HasSuffix(l, "(deleted)") && strings.Contains(l, ".so") && (strings.Contains(l, " /usr/lib/") || strings.Contains(l, " /lib/")) {
				found = true
				break
			}
		}
		_ = f.Close()
		if found {
			return true
		}
	}
	return false
}
