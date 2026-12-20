// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package supervise keeps the services vgwd starts running: the init
// system starts vgwd and nothing else (SPEC §2.1 rule 4, D14).
package supervise

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Manager runs named programs and restarts them when they exit.
type Manager struct {
	Log func(format string, a ...any)

	mu    sync.Mutex
	procs map[string]*proc
}

type proc struct {
	key  string
	stop chan struct{}
	done chan struct{}
	mu   sync.Mutex
	cmd  *exec.Cmd
}

// New returns an empty Manager.
func New(log func(string, ...any)) *Manager {
	return &Manager{Log: log, procs: map[string]*proc{}}
}

// Names lists the programs being kept running.
func (m *Manager) Names() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for n := range m.procs {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Ensure runs the program under the name. A program already running under
// that name with the same command is left alone; one with a different
// command is replaced. It reports whether a program was started.
func (m *Manager) Ensure(name string, argv, env []string) bool {
	key := strings.Join(argv, "\x00") + "\x01" + strings.Join(env, "\x00")
	return m.EnsureFunc(name, key, func() *exec.Cmd {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = env
		return cmd
	})
}

// EnsureFunc is Ensure for a program that needs more than a command line:
// another user, open files handed over. mk is called for every start; key
// says when two of them are the same program.
func (m *Manager) EnsureFunc(name, key string, mk func() *exec.Cmd) bool {
	m.mu.Lock()
	old := m.procs[name]
	if old != nil && old.key == key {
		m.mu.Unlock()
		return false
	}
	m.mu.Unlock()
	if old != nil {
		m.Stop(name)
	}
	p := &proc{key: key, stop: make(chan struct{}), done: make(chan struct{})}
	m.mu.Lock()
	m.procs[name] = p
	m.mu.Unlock()
	go m.loop(name, p, mk)
	return true
}

// handed are the files of a command that mk has opened for it.
var handed sync.Map // *exec.Cmd: []*os.File

// CloseOnceStarted has files that cmd, made by the mk of EnsureFunc, is
// handed closed here as soon as the program has its own copies, or could
// not be started (D365): not before, however long that takes.
func CloseOnceStarted(cmd *exec.Cmd, files []*os.File) { handed.Store(cmd, files) }

func (m *Manager) loop(name string, p *proc, mk func() *exec.Cmd) {
	defer close(p.done)
	wait := time.Second
	for {
		cmd := mk()
		out, _ := cmd.StdoutPipe()
		cmd.Stderr = cmd.Stdout
		started := time.Now()
		err := cmd.Start()
		if files, ok := handed.LoadAndDelete(cmd); ok {
			for _, f := range files.([]*os.File) {
				if f != nil {
					f.Close()
				}
			}
		}
		if err != nil {
			m.Log("%s: cannot start: %v", name, err)
		} else {
			p.mu.Lock()
			p.cmd = cmd
			p.mu.Unlock()
			// A stop that arrived while the program was being started
			// found nothing to signal: end it here.
			select {
			case <-p.stop:
				_ = cmd.Process.Kill()
			default:
			}
			m.copy(name, out)
			err := cmd.Wait()
			select {
			case <-p.stop:
				return
			default:
			}
			m.Log("%s: exited (%v); restarting", name, err)
		}
		// A program that ran for a while starts again at once; one that
		// keeps failing is retried more and more slowly.
		if time.Since(started) > time.Minute {
			wait = time.Second
		}
		select {
		case <-p.stop:
			return
		case <-time.After(wait):
		}
		if wait < 30*time.Second {
			wait *= 2
		}
	}
}

// maxLine is how much of one line of a program's output is passed on: well
// below the 48 KiB at which the journal begins an entry of its own.
const maxLine = 16 << 10

// copy passes the program's output on line by line until it ends. It must
// never stop before that: nobody else empties the pipe, and a program that
// cannot write its log stands still. A longer line is therefore cut, not
// an error (D359).
func (m *Manager) copy(name string, r io.Reader) {
	br := bufio.NewReaderSize(r, maxLine)
	for {
		line, more, err := br.ReadLine()
		if err != nil {
			return
		}
		text := string(line)
		for more && err == nil {
			_, more, err = br.ReadLine()
			if !more {
				text += " [cut]"
			}
		}
		m.Log("%s: %s", name, text)
	}
}

// Stop ends the program and stops restarting it.
func (m *Manager) Stop(name string) {
	m.mu.Lock()
	p := m.procs[name]
	delete(m.procs, name)
	m.mu.Unlock()
	if p == nil {
		return
	}
	close(p.stop)
	// Ask politely until it is gone, then insist. The program may be
	// between two runs, or only just starting, so the process is looked
	// up again each time.
	signal := func(sig syscall.Signal) {
		p.mu.Lock()
		cmd := p.cmd
		p.mu.Unlock()
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Signal(sig)
		}
	}
	deadline := time.After(10 * time.Second)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	signal(syscall.SIGTERM)
	for {
		select {
		case <-p.done:
			return
		case <-tick.C:
			signal(syscall.SIGTERM)
		case <-deadline:
			signal(syscall.SIGKILL)
			<-p.done
			return
		}
	}
}

// Restart ends the program the way Stop does and has it started again at
// once, made anew: a program that reads its files only at its start reads
// them again (D294: a renewed certificate). It reports whether one ran.
func (m *Manager) Restart(name string) bool {
	m.mu.Lock()
	p := m.procs[name]
	m.mu.Unlock()
	if p == nil {
		return false
	}
	p.mu.Lock()
	cmd := p.cmd
	p.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return false
	}
	return cmd.Process.Signal(syscall.SIGTERM) == nil
}

// StopAll ends every program.
func (m *Manager) StopAll() {
	for _, n := range m.Names() {
		m.Stop(n)
	}
}
