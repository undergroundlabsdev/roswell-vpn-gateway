// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/initflow"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
)

// answers is a person at the terminal: each question gets the next line.
func answers(lines ...string) func(string) (string, error) {
	return func(string) (string, error) {
		if len(lines) == 0 {
			return "", io.EOF
		}
		l := lines[0]
		lines = lines[1:]
		return l, nil
	}
}

// "vgw-init apply" asks for the password of admin, twice, with the
// wizard's rules; what is wrong is said and asked again, three times at
// most (D362).
func TestFirstPassword(t *testing.T) {
	var said bytes.Buffer
	const good = "a few words, easy to remember"
	if pw, err := firstPassword(answers("short", "short", good, "another one altogether", good, good), &said); err != nil || pw != good {
		t.Fatalf("%q %v", pw, err)
	}
	for _, want := range []string{"at least 12 characters", "not the same"} {
		if !strings.Contains(said.String(), want) {
			t.Errorf("not said: %q in\n%s", want, said.String())
		}
	}
	if strings.Contains(said.String(), good) {
		t.Error("the password was written to the terminal")
	}
	if pw, err := firstPassword(answers("a", "a", "b", "b", "c", "c", good, good), io.Discard); err == nil || pw != "" {
		t.Errorf("a fourth try: %q %v", pw, err)
	}
	if _, err := firstPassword(answers(), io.Discard); !errors.Is(err, io.EOF) {
		t.Errorf("the terminal went away: %v", err)
	}
}

// What "vgw-init apply" says at its end: how to log in and to confirm,
// and, when it made no account, the one command that makes it (D362).
func TestClosing(t *testing.T) {
	c := &initflow.Conversion{First: true, Timeout: 10 * time.Minute, Deadline: time.Now().Add(10 * time.Minute),
		Management: platform.Port{Name: "enX0", Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")}}}
	with, without := closing(c, true), closing(c, false)
	const command = "vgw admin create admin"
	if strings.Contains(with, command) || !strings.Contains(with, "https://192.0.2.10/") || !strings.Contains(with, "as admin with the password that you selected") {
		t.Errorf("with an account:\n%s", with)
	}
	if strings.Count(without, command) != 1 || strings.Contains(without, "you selected") {
		t.Errorf("without one:\n%s", without)
	}
	for _, s := range []string{with, without} {
		if !strings.Contains(s, "vgw-init confirm") || !strings.Contains(s, "in 10 minutes or less") {
			t.Errorf("the confirmation:\n%s", s)
		}
	}
	// A run on a machine that waits for nothing says nothing of it.
	c.First = false
	if s := closing(c, true); strings.Contains(s, "confirm") {
		t.Errorf("nothing to confirm:\n%s", s)
	}
}

// machine is what "vgw-init unit" asks of the platform.
type machine struct{ boot, ssh error }

func (m machine) StartAtBoot(context.Context, string) (bool, error)             { return true, m.boot }
func (m machine) KeysOnlySSH(context.Context) ([]string, error)                 { return []string{"a note"}, m.ssh }
func (m machine) EnsureSwap(context.Context, platform.SwapRecord) (bool, error) { return false, nil }

// The steps of an upgrade do not wait for each other: SSH is set also when
// the service of vgwd could not be written, which left sshd with settings
// nobody answered any more; and what is said of SSH is what is the case
// (D364).
func TestUnit(t *testing.T) {
	dir := t.TempDir()
	if err := localstate.Save(dir, &localstate.State{}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		m    machine
		rc   int
		want []string
		not  string
	}{
		{machine{}, 0, []string{"SSH: a note"}, "error"},
		{machine{boot: errors.New("no room")}, 1, []string{"no room", "SSH: a note"}, "did not change"},
		{machine{ssh: errors.New("sshd says no")}, 1, []string{"SSH did not change", "sshd says no", "password and the code", "vgw-init unit"}, "half"},
		{machine{ssh: fmt.Errorf("%w: disk full", platform.ErrSSHHalf)}, 1, []string{"disk full", "console"}, "did not change"},
	} {
		var out, errw bytes.Buffer
		if rc := unit(context.Background(), c.m, dir, "/usr/sbin/vgwd", &out, &errw); rc != c.rc {
			t.Errorf("%+v: exit %d", c.m, rc)
		}
		for _, w := range c.want {
			if !strings.Contains(errw.String(), w) {
				t.Errorf("%+v: not said: %q in\n%s", c.m, w, errw.String())
			}
		}
		if strings.Contains(errw.String(), c.not) {
			t.Errorf("%+v: said %q:\n%s", c.m, c.not, errw.String())
		}
	}
}

// "vgw-init confirm" without root says that root is needed, not that the
// time ran out: the marker is root's to read (D362).
func TestConfirmNeedsRoot(t *testing.T) {
	old := isRoot
	isRoot = func() bool { return false }
	defer func() { isRoot = old }()
	var errw bytes.Buffer
	if rc := run([]string{"confirm"}, io.Discard, &errw); rc != 1 || !strings.Contains(errw.String(), "root") || strings.Contains(errw.String(), "late") {
		t.Errorf("exit %d: %s", rc, errw.String())
	}
}

// The shell's completion (D337): every command of the usage text, and
// every option of "apply".
func TestComplete(t *testing.T) {
	ask := func(words ...string) []string {
		var out bytes.Buffer
		if rc := run(append([]string{"__complete"}, words...), &out, io.Discard); rc != 0 {
			t.Fatalf("%q: exit %d", words, rc)
		}
		return strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	}
	var commands []string
	for _, l := range strings.Split(usageText, "\n") {
		if strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") {
			commands = append(commands, strings.Fields(l)[0])
		}
	}
	slices.Sort(commands)
	if got := ask(""); got[0] != "words" || !slices.Equal(got[1:], commands) {
		t.Errorf("commands: %q, want %q", got, commands)
	}
	var opts []string
	fs, _, _ := applyFlags(io.Discard)
	fs.VisitAll(func(f *flag.Flag) { opts = append(opts, "--"+f.Name) })
	if got := ask("apply", "-"); !slices.Equal(got[1:], opts) || len(opts) != 2 {
		t.Errorf("apply: %q, want %q", got, opts)
	}
	if got := ask("apply", "--confirm-timeout", ""); !slices.Equal(got, []string{"words"}) {
		t.Errorf("a value: %q", got)
	}
	if got := ask("check", ""); !slices.Equal(got, []string{"words"}) {
		t.Errorf("check: %q", got)
	}
}

// "vgw-init update" is the update service's command (D374): root only, and
// it does only what vgwd asked for.
func TestUpdateNeedsRoot(t *testing.T) {
	old := isRoot
	isRoot = func() bool { return false }
	defer func() { isRoot = old }()
	var errw bytes.Buffer
	if rc := run([]string{"update"}, io.Discard, &errw); rc != 1 || !strings.Contains(errw.String(), "root") {
		t.Errorf("exit %d: %s", rc, errw.String())
	}
	if !strings.Contains(usageText, "\n  update ") {
		t.Error("the usage text does not name update")
	}
}

// The restart in the update window does not wait for the machine to stop:
// systemd stopped the update service with a signal, and its journal said
// "Failed with result 'signal'" for a run that went well (lab test of D386).
func TestTheUpdateRestartDoesNotWait(t *testing.T) {
	if strings.Join(rebootArgs, " ") != "reboot --no-block" {
		t.Errorf("systemctl %v", rebootArgs)
	}
	// systemd stops the service at once when the machine goes down: from
	// the moment it asks for the restart, the service takes no notice of
	// SIGTERM and ends with 0 by itself (seen again in the lab: "--no-block"
	// alone was not enough). A SIGTERM here would end the test binary.
	defer signal.Reset(syscall.SIGTERM)
	err := askRestart(func() error { return syscall.Kill(os.Getpid(), syscall.SIGTERM) })
	time.Sleep(200 * time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
}
