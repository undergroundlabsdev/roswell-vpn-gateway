// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package watch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/safefile"
)

// Linux is the watch's System on a gateway.
type Linux struct {
	// Root is the file system's root, "/".
	Root string
	// Socket is vgwd's control socket.
	Socket string
}

func (l Linux) systemctl(timeout time.Duration, args ...string) (string, error) {
	return bounded(timeout, "systemctl", args...)
}

// bounded runs a program and gives up on it after the timeout, also when
// the program cannot be ended: one that hangs must not stop the watch
// (found in the lab: a hung swanctl that its profile would not let the
// watch kill kept the watch waiting for good).
func bounded(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if ctx.Err() != nil {
			return "", fmt.Errorf("no answer within %s", timeout)
		}
		return strings.TrimSpace(out.String()), err
	case <-time.After(timeout + 5*time.Second):
		return "", fmt.Errorf("%s did not end within %s and could not be ended", name, timeout)
	}
}

// State implements System.
func (l Linux) State(unit string) string {
	out, _ := l.systemctl(15*time.Second, "is-active", unit)
	if i := strings.IndexByte(out, '\n'); i >= 0 {
		out = out[:i]
	}
	return out
}

// Systemctl implements System. Only start and restart: the watch never
// enables or disables a service.
func (l Linux) Systemctl(verb, unit string) error {
	if verb != "start" && verb != "restart" {
		return fmt.Errorf("not a verb of the watch: %s", verb)
	}
	if out, err := l.systemctl(3*time.Minute, verb, unit); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// MainPID implements System.
func (l Linux) MainPID(unit string) int {
	out, err := l.systemctl(15*time.Second, "show", "-p", "MainPID", "--value", unit)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(out)
	return n
}

// Terminate implements System.
func (l Linux) Terminate(pid int) error {
	if pid <= 1 {
		return errors.New("no such process")
	}
	return syscall.Kill(pid, syscall.SIGTERM)
}

// Enabled implements System: the link that starts the service at boot.
func (l Linux) Enabled(unit string) bool {
	_, err := os.Stat(filepath.Join(l.Root, "etc/systemd/system/multi-user.target.wants", unit))
	return err == nil
}

// ProbeTimeout is how long a probe waits for an answer.
const ProbeTimeout = 10 * time.Second

// Probe implements System.
func (l Linux) Probe(s Service) (bool, error) {
	switch s.Probe {
	case ProbeVgwd:
		resp, err := control.Call(l.Socket, control.Request{Op: control.OpPing}, 2*ProbeTimeout)
		if err != nil {
			return false, err
		}
		if resp.Error != "" {
			return false, errors.New(resp.Error)
		}
		return resp.Text == control.PingBusy, nil
	case ProbeIKE:
		// The IKE daemon's own control socket answers its statistics.
		if !strings.HasPrefix(s.Arg, "/run/roswell/ike/") || strings.Contains(s.Arg, "..") {
			return false, fmt.Errorf("not an IKE daemon's socket: %s", s.Arg)
		}
		out, err := bounded(ProbeTimeout, "swanctl", "--stats", "--uri", "unix://"+s.Arg)
		if err != nil && out != "" {
			return false, fmt.Errorf("%v: %s", err, lastLine(out))
		}
		if err != nil {
			return false, err
		}
		return false, nil
	}
	return false, nil
}

// lastLine: swanctl says what went wrong last, after its plugins' notes.
func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// The SNMP daemon keeps the users' keys in its own file once it has read
// them (D244).
const snmpPersist = "/var/lib/snmp/snmpd.conf"

// prepareSNMPUsers takes the users out of the SNMP daemon's own file
// before it starts, so that it has only those of the gateway's file. The
// file is read and replaced without following a link, and stays the
// daemon user's (D293). Its engine ID and boot count stay.
func prepareSNMPUsers(root string) error {
	path := filepath.Join(root, snmpPersist)
	b, err := safefile.Read(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var keep []string
	for _, ln := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(ln, "usmUser") && !strings.HasPrefix(ln, "createUser") {
			keep = append(keep, ln)
		}
	}
	if len(keep) == len(strings.Split(string(b), "\n")) {
		return nil
	}
	uid, gid := safefile.Owner(path)
	return safefile.WriteOwned(path, []byte(strings.Join(keep, "\n")), 0o600, uid, gid)
}

// Notify tells systemd something (READY=1, WATCHDOG=1) when it asked to
// be told: Type=notify and WatchdogSec in the service.
func Notify(state string) {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	if strings.HasPrefix(sock, "@") {
		sock = "\x00" + sock[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte(state))
}
