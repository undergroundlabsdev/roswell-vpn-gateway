// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package watch

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Proc is one process, as the watch sees it in /proc.
type Proc struct {
	PID  int
	Unit string // the systemd service it runs in: "roswell-ike-OUT-0001.service"
	Exe  string // its program, without the kernel's " (deleted)"
}

// Procs lists the processes with the service each runs in, below root
// (the file system's, or a test's).
func Procs(root string) []Proc {
	ents, _ := os.ReadDir(filepath.Join(root, "proc"))
	var out []Proc
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		dir := filepath.Join(root, "proc", e.Name())
		p := Proc{PID: pid, Unit: unitOf(filepath.Join(dir, "cgroup"))}
		if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
			p.Exe = strings.TrimSuffix(exe, " (deleted)")
		}
		out = append(out, p)
	}
	return out
}

// unitOf reads the service of a process from its control group:
// "0::/system.slice/roswell-ike-OUT-0001.service/vrf/..." gives the IKE
// daemon's service.
func unitOf(cgroupFile string) string {
	b, err := os.ReadFile(cgroupFile)
	if err != nil {
		return ""
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(ln, "0::") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(ln, "0::"), "/")
		for i, p := range parts {
			if p == "system.slice" && i+1 < len(parts) && strings.HasSuffix(parts[i+1], ".service") {
				return parts[i+1]
			}
		}
	}
	return ""
}

// Stale reports whether a process runs a program file or a library that
// has been replaced on disk since it started, as an upgrade does, and
// which. Only the operating system's and the product's own files count:
// what is mapped from /usr (on Debian 13 also /lib, /bin and /sbin) and
// may be run. A deleted file elsewhere, such as a daemon's own temporary
// file, is not an upgrade.
func Stale(root string, pid int) (bool, string) {
	dir := filepath.Join(root, "proc", strconv.Itoa(pid))
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil && strings.HasSuffix(exe, " (deleted)") {
		if f := strings.TrimSuffix(exe, " (deleted)"); systemFile(f) {
			return true, f
		}
	}
	f, err := os.Open(filepath.Join(dir, "maps"))
	if err != nil {
		return false, ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// address perms offset dev inode path
		fields := strings.Fields(sc.Text())
		if len(fields) < 7 || !strings.Contains(fields[1], "x") || fields[len(fields)-1] != "(deleted)" {
			continue
		}
		path := strings.Join(fields[5:len(fields)-1], " ")
		if systemFile(path) {
			return true, path
		}
	}
	return false, ""
}

func systemFile(path string) bool {
	for _, p := range []string{"/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// Packaging reports whether packages are being installed: dpkg or apt
// runs. The watch then leaves replaced files alone, as the packages'
// own scripts restart what they replace.
func Packaging(root string) bool {
	ents, _ := os.ReadDir(filepath.Join(root, "proc"))
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, "proc", e.Name(), "comm"))
		if err != nil {
			continue
		}
		switch strings.TrimSpace(string(b)) {
		case "dpkg", "apt", "apt-get", "aptitude", "unattended-upgr":
			return true
		}
	}
	return false
}
