// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package watch

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Proc is one process, as the watchdog sees it in /proc.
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

// inodeOf is the inode of a file as it is on disk now, 0 when it is not
// there.
func inodeOf(root, path string) uint64 {
	fi, err := os.Stat(filepath.Join(root, path))
	if err != nil {
		return 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

func systemFile(path string) bool {
	for _, p := range []string{"/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// The package manager's files, below the root.
const (
	DpkgLockFrontend = "var/lib/dpkg/lock-frontend"
	DpkgLock         = "var/lib/dpkg/lock"
	DpkgStatus       = "var/lib/dpkg/status"
	DpkgUpdates      = "var/lib/dpkg/updates"
)

// Dpkg is what the package manager is doing, as the watchdog sees it (D340).
type Dpkg struct {
	// Busy: dpkg, or a front end such as apt, holds one of dpkg's locks.
	// apt holds its lock from the start of an install, upgrade or removal
	// to its end, across its runs of dpkg and its hooks; apt-get update
	// and the questions (apt list, apt-cache policy) take neither.
	Busy bool
	// Unfinished are the packages dpkg left between two states (unpacked,
	// half-configured, triggers pending, ...), and "dpkg's journal" when
	// it holds changes not yet in the status: an upgrade that is not over,
	// or one that failed (dpkg --audit lists them).
	Unfinished []string
	// Stamp changes whenever dpkg writes its status file, which it does
	// at the end of every install, upgrade and removal.
	Stamp string
	// Written is when dpkg last wrote its status file: the end of its
	// last run (D350). Zero when there is none.
	Written time.Time
}

// Recent says whether dpkg wrote its status file within UpgradeRecent
// before now (a clock set back by less than a minute since counts too).
func (d Dpkg) Recent(now time.Time) bool {
	if d.Written.IsZero() {
		return false
	}
	age := now.Sub(d.Written)
	return age > -time.Minute && age < UpgradeRecent
}

// ReadDpkg reads what dpkg is doing. prev is what it read the last time:
// the status file is read again only when it changed.
func ReadDpkg(root string, prev Dpkg) Dpkg {
	d := Dpkg{Busy: lockHeld(filepath.Join(root, DpkgLockFrontend)) || lockHeld(filepath.Join(root, DpkgLock))}
	fi, err := os.Stat(filepath.Join(root, DpkgStatus))
	if err != nil {
		return d
	}
	// dpkg writes a new file and renames it into place: its inode changes
	// at every write, also within one tick of the file system's clock.
	d.Stamp = strconv.FormatUint(inodeOf(root, "/"+DpkgStatus), 10) + " " + fi.ModTime().UTC().Format(time.RFC3339Nano) + " " + strconv.FormatInt(fi.Size(), 10)
	d.Written = fi.ModTime()
	if d.Stamp == prev.Stamp {
		d.Unfinished = prev.Unfinished
	} else {
		d.Unfinished = unfinished(filepath.Join(root, DpkgStatus))
	}
	if ents, err := os.ReadDir(filepath.Join(root, DpkgUpdates)); err == nil {
		for _, e := range ents {
			if _, err := strconv.Atoi(e.Name()); err == nil {
				d.Unfinished = append(append([]string(nil), d.Unfinished...), "dpkg's journal")
				break
			}
		}
	}
	return d
}

// lockHeld reports whether a process holds a lock on the file, as dpkg
// and apt do on theirs (fcntl's record locks). The watchdog only asks, and
// takes none.
func lockHeld(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	lk := syscall.Flock_t{Type: syscall.F_WRLCK}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lk); err != nil {
		return false
	}
	return lk.Type != syscall.F_UNLCK
}

// unfinished lists the packages of dpkg's status file that are neither
// installed nor removed, or that dpkg says must be installed again.
func unfinished(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	pkg := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		ln := sc.Text()
		switch {
		case ln == "":
			pkg = ""
		case strings.HasPrefix(ln, "Package: "):
			pkg = strings.TrimSpace(strings.TrimPrefix(ln, "Package: "))
		case strings.HasPrefix(ln, "Status: ") && pkg != "":
			// want flag status
			w := strings.Fields(strings.TrimPrefix(ln, "Status: "))
			if len(w) != 3 {
				continue
			}
			switch w[2] {
			case "installed", "not-installed", "config-files":
				if w[1] != "reinstreq" {
					continue
				}
			}
			out = append(out, pkg)
		}
	}
	sort.Strings(out)
	return out
}
