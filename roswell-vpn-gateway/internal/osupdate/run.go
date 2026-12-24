// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package osupdate

import (
	"bufio"
	"context"
	"errors"
	"fmt"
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
}

// outputLines is how many of apt's last lines a run keeps.
const outputLines = 20

// installTimeout is the longest an upgrade may take.
const installTimeout = 90 * time.Minute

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
	fmt.Printf("Installs the %s updates, asked by %s.\n", kindWord(r.Kind), whoOf(r))
	err = install(ctx, m, r)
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
	out, err := m.Exec(ctx, aptEnv, "apt-get", "update", "-q")
	keepOutput(m, r, out)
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
	c, cancel := context.WithTimeout(ctx, installTimeout)
	defer cancel()
	args := append([]string{"-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "-o", "DPkg::Lock::Timeout=600"}, kindArgs(r.Kind)...)
	out, err = m.Exec(c, aptEnv, "apt-get", append(args, "upgrade", "--with-new-pkgs")...)
	keepOutput(m, r, out)
	if err != nil {
		return fmt.Errorf("apt could not install the updates: %s", lastLine(out, err))
	}
	r.Installed = plan
	return nil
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
		if l = strings.TrimSpace(l); l != "" {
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
