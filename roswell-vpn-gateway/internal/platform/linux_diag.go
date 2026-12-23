// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Troubleshooting (D261): the operating system's own tools, run as they
// are and inside the routing instance asked for. Every argument is a
// value the caller has checked; nothing goes through a shell.

const (
	captureFile = "run/roswell/capture.pcap"
	captureNew  = "run/roswell/capture-new.pcap"
	// CaptureSnap is how much of each packet a capture keeps, in bytes.
	CaptureSnap = 2048
)

// inVRF makes the command run inside a routing instance; "" is the
// default one, where management lives.
func inVRF(vrf string, argv ...string) []string {
	if vrf == "" {
		return argv
	}
	return append([]string{"ip", "vrf", "exec", vrf}, argv...)
}

// tool runs a troubleshooting command and gives what it wrote. A tool
// that ends with a failure (no answer to a ping) has still said what
// there is to say: the error is only kept when it wrote nothing.
func (l *Linux) tool(ctx context.Context, argv []string) (string, error) {
	out, err := l.run(ctx, argv[0], argv[1:]...)
	text := strings.TrimRight(string(out), "\n")
	if err != nil && strings.TrimSpace(text) == "" {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("%s did not finish in the time limit and was stopped", argv[0])
		}
		return "", err
	}
	return text, nil
}

// Ping implements Diag.
func (l *Linux) Ping(ctx context.Context, vrf string, target, source netip.Addr, count, size int, noFragment bool) (string, string, error) {
	argv := []string{"ping", "-n", "-c", strconv.Itoa(count), "-W", "2", "-s", strconv.Itoa(size)}
	if noFragment {
		argv = append(argv, "-M", "do")
	}
	if source.IsValid() {
		argv = append(argv, "-I", source.String())
	}
	argv = append(argv, target.String())
	out, err := l.tool(ctx, inVRF(vrf, argv...))
	return strings.Join(argv, " "), out, err
}

// Traceroute implements Diag.
func (l *Linux) Traceroute(ctx context.Context, vrf string, target, source netip.Addr, icmp bool) (string, string, error) {
	argv := []string{"traceroute", "-n", "-w", "2", "-q", "1", "-m", "30"}
	if target.Is6() {
		argv = append(argv, "-6")
	}
	if icmp {
		argv = append(argv, "-I")
	}
	if source.IsValid() {
		argv = append(argv, "-s", source.String())
	}
	argv = append(argv, target.String())
	out, err := l.tool(ctx, inVRF(vrf, argv...))
	return strings.Join(argv, " "), out, err
}

// NeighborTable implements Diag.
func (l *Linux) NeighborTable(ctx context.Context) (string, error) {
	out, err := l.run(ctx, "ip", "-j", "neigh", "show")
	return string(out), err
}

// RouteGet implements Diag.
func (l *Linux) RouteGet(ctx context.Context, vrf string, target, source netip.Addr) (string, error) {
	argv := []string{"-j", "route", "get", target.String()}
	if source.IsValid() {
		argv = append(argv, "from", source.String())
	}
	if vrf != "" {
		argv = append(argv, "vrf", vrf)
	}
	out, err := l.run(ctx, "ip", argv...)
	if err != nil {
		// The kernel's own words ("Network is unreachable") are the answer.
		text := strings.TrimSpace(string(out))
		text = strings.TrimPrefix(text, "RTNETLINK answers: ")
		if text == "" {
			return "", err
		}
		return "", errors.New(text)
	}
	return string(out), nil
}

// LinkCounters implements Diag.
func (l *Linux) LinkCounters(ctx context.Context) (string, error) {
	out, err := l.run(ctx, "ip", "-j", "-s", "link", "show")
	return string(out), err
}

// IKELog implements Diag: the system journal's lines of the IKE daemon of
// one Outside interface, oldest first.
func (l *Linux) IKELog(ctx context.Context, out Instance, lines int) (string, error) {
	unit := ikeUnit(out.Label())
	if _, err := os.Stat(filepath.Join(l.path(unitDir), unit)); err != nil {
		return "", fmt.Errorf("the IKE daemon of %s is not running", out.Label())
	}
	text, err := l.run(ctx, "journalctl", "--no-pager", "-q", "-o", "short-iso", "-n", strconv.Itoa(lines), "-u", unit)
	if err != nil {
		return "", fmt.Errorf("the system journal does not answer: %w", err)
	}
	return string(text), nil
}

// Journal implements Diag.
func (l *Linux) Journal(ctx context.Context, units []string, lines int) (string, error) {
	args := []string{"--no-pager", "-q", "-o", "short-iso", "-n", strconv.Itoa(lines)}
	for _, u := range units {
		args = append(args, "-u", u)
	}
	text, err := l.run(ctx, "journalctl", args...)
	if err != nil {
		return "", fmt.Errorf("the system journal does not answer: %w", err)
	}
	// The routing daemon repeats a line it refuses, with its password, in
	// its own log too, and an earlier release did in vgwd's (D363).
	return hideInJournal(string(text)), nil
}

// Capture implements Diag. The file is root's alone, and in memory only
// (/run): it holds traffic.
func (l *Linux) Capture(ctx context.Context, device, filter string, packets, seconds int) (string, error) {
	file := l.path(captureFile)
	// The name ends as a capture file's does: the system's confinement of
	// tcpdump (AppArmor) lets it write no other.
	tmp := l.path(captureNew)
	_ = os.Remove(tmp)
	// Made here, for root alone, before tcpdump writes to it: tcpdump would
	// make it readable by every account of the machine for as long as it
	// runs (D363).
	made, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if err := made.Close(); err != nil {
		return "", err
	}
	// tcpdump only writes the packets down here; it reads none of them,
	// so it keeps root's rights to write root's file. The time limit ends
	// it as a Ctrl-C would, and it then closes the file properly.
	argv := []string{"timeout", "-s", "INT", "-k", "5", strconv.Itoa(seconds),
		"tcpdump", "-Z", "root", "-i", device, "-n", "-U", "-s", strconv.Itoa(CaptureSnap), "-c", strconv.Itoa(packets), "-w", tmp}
	if filter != "" {
		argv = append(argv, "--", filter)
	}
	out, err := l.run(ctx, argv[0], argv[1:]...)
	said := strings.TrimSpace(string(out))
	// A capture without a packet has its head all the same.
	if st, statErr := os.Stat(tmp); statErr != nil || st.Size() == 0 {
		_ = os.Remove(tmp)
		if err == nil {
			err = errors.New("the packet capture did not write data")
		}
		// tcpdump's own complaint (a filter it cannot read) is the answer.
		for _, ln := range strings.Split(said, "\n") {
			if strings.HasPrefix(ln, "tcpdump: ") && !strings.Contains(ln, "listening on") {
				return "", errors.New(strings.TrimPrefix(ln, "tcpdump: "))
			}
		}
		return "", err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, file); err != nil {
		return "", err
	}
	return said, nil
}

// CaptureText implements Diag. Reading a capture, tcpdump gives up root's
// rights once the file is open (its default), so the code that takes the
// packets apart runs without them.
func (l *Linux) CaptureText(ctx context.Context, packets int) (string, error) {
	out, err := l.run(ctx, "tcpdump", "-r", l.path(captureFile), "-n", "-tttt", "-c", strconv.Itoa(packets))
	if err != nil && len(out) == 0 {
		return "", err
	}
	var keep []string
	for _, ln := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		// What tcpdump says about the file itself is not a packet.
		if strings.HasPrefix(ln, "reading from file ") || strings.HasPrefix(ln, "dropped privs to ") {
			continue
		}
		keep = append(keep, ln)
	}
	return strings.Join(keep, "\n"), nil
}

// CaptureData implements Diag.
func (l *Linux) CaptureData() ([]byte, error) { return os.ReadFile(l.path(captureFile)) }

// CaptureDelete implements Diag.
func (l *Linux) CaptureDelete() error {
	_ = os.Remove(l.path(captureNew))
	if err := os.Remove(l.path(captureFile)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
