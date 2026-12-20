// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package watch

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Whether a process must be restarted after an upgrade is decided from
// what it runs, by file identity and content (D340): for its program and
// every library it has mapped to run, the copy it runs (device, inode and
// a SHA-256 of its content) against the file on disk now. A file replaced
// by other content needs a restart; one reinstalled with the same content
// (apt-get install --reinstall: a new inode, the same bytes) does not.
//
// The running copy's content is read through the process
// (/proc/<pid>/exe, /proc/<pid>/map_files/...), so that it is the copy
// that runs even once the file on disk was replaced. map_files can be
// opened only with CAP_SYS_ADMIN or CAP_CHECKPOINT_RESTORE, which the
// watchdog does not have (vgw, run by root, does): the watchdog reads a
// library's content from the file on disk when it records the process,
// while that file is still the one the process runs (same device and
// inode), and keeps it. A running copy it could read neither way (a
// library already replaced when the watchdog first saw the process) has
// no content, and its being replaced is enough, as before D340.

// FileID is a file's identity: device and inode, and on disk its size and
// time, which a change of content changes.
type FileID struct {
	Dev, Ino uint64
	Size     int64
	MTime    int64 // nanoseconds
}

func idOf(fi os.FileInfo) FileID {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return FileID{}
	}
	return FileID{Dev: uint64(st.Dev), Ino: st.Ino, Size: fi.Size(), MTime: fi.ModTime().UnixNano()}
}

// Hasher hashes files and keeps what it hashed, by identity: a file
// whose identity did not change is not read again.
type Hasher struct {
	cache map[string]string
	// Hashed counts the files read.
	Hashed int
}

func (h *Hasher) sum(key string, open func() (io.ReadCloser, error)) string {
	if h.cache == nil || len(h.cache) > 4096 {
		h.cache = map[string]string{}
	}
	if s, ok := h.cache[key]; ok {
		return s
	}
	f, err := open()
	if err != nil {
		return ""
	}
	defer f.Close()
	d := sha256.New()
	if _, err := io.Copy(d, f); err != nil {
		return ""
	}
	h.Hashed++
	s := hex.EncodeToString(d.Sum(nil))
	h.cache[key] = s
	return s
}

// onDisk is the file at path as it is on disk now, and its content's hash
// ("" when it is not there).
func (h *Hasher) onDisk(root, path string) (FileID, string) {
	full := filepath.Join(root, path)
	fi, err := os.Stat(full)
	if err != nil {
		return FileID{}, ""
	}
	id := idOf(fi)
	return id, h.sum(fmt.Sprintf("disk %d:%d:%d:%d", id.Dev, id.Ino, id.Size, id.MTime), func() (io.ReadCloser, error) { return os.Open(full) })
}

// RunFile is one executable file a process runs.
type RunFile struct {
	Path string
	// Dev and Ino are the copy the process runs; Hash its content, ""
	// when it could not be read; FromDisk: read from the file on disk
	// when the process was recorded, which was that copy then.
	Dev, Ino uint64
	Hash     string
	FromDisk bool
	// Disk is the file on disk as last looked at, DiskHash its content.
	Disk     FileID
	DiskHash string
	// mapping is the address range it is mapped at ("" for the program
	// seen only through exe), the name of its entry in map_files.
	mapping string
}

// differs says whether the file on disk is not what the process runs.
func (f *RunFile) differs() bool {
	if f.DiskHash == "" {
		return true // gone, or unreadable
	}
	if f.Hash != "" {
		return f.DiskHash != f.Hash
	}
	// The running content is not known: only the same file counts. By
	// inode: the device the kernel gives in maps is the file system's,
	// which stat's is not on btrfs.
	return f.Disk.Ino != f.Ino
}

// ProcRecord is what a process runs, as recorded when it was first seen.
type ProcRecord struct {
	PID   int
	Files []*RunFile
}

// RecordProc records what a process runs: its program and the system's
// files it has mapped to run (/usr, and on Debian 13 /lib, /lib64, /bin and
// /sbin; a daemon's own temporary files do not count).
func RecordProc(root string, pid int, h *Hasher) *ProcRecord {
	dir := filepath.Join(root, "proc", strconv.Itoa(pid))
	rec := &ProcRecord{PID: pid}
	seen := map[string]*RunFile{}
	if f, err := os.Open(filepath.Join(dir, "maps")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			// address perms offset dev inode path [(deleted)]
			fields := strings.Fields(sc.Text())
			if len(fields) < 6 || !strings.Contains(fields[1], "x") {
				continue
			}
			end := len(fields)
			if fields[end-1] == "(deleted)" {
				end--
			}
			path := strings.Join(fields[5:end], " ")
			if !systemFile(path) || seen[path] != nil {
				continue
			}
			rf := &RunFile{Path: path, mapping: mapName(fields[0])}
			rf.Ino, _ = strconv.ParseUint(fields[4], 10, 64)
			if maj, min, ok := strings.Cut(fields[3], ":"); ok {
				a, _ := strconv.ParseUint(maj, 16, 32)
				b, _ := strconv.ParseUint(min, 16, 32)
				rf.Dev = unix.Mkdev(uint32(a), uint32(b))
			}
			seen[path] = rf
			rec.Files = append(rec.Files, rf)
		}
		f.Close()
	}
	// The program, when it is not among the mappings (it always is on
	// Linux; the link names it all the same).
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		if path := strings.TrimSuffix(exe, " (deleted)"); systemFile(path) && seen[path] == nil {
			rf := &RunFile{Path: path}
			if fi, err := os.Stat(filepath.Join(dir, "exe")); err == nil {
				id := idOf(fi)
				rf.Dev, rf.Ino = id.Dev, id.Ino
			}
			seen[path] = rf
			rec.Files = append([]*RunFile{rf}, rec.Files...)
		}
	}
	for _, rf := range rec.Files {
		rf.Disk, rf.DiskHash = h.onDisk(root, rf.Path)
		rf.Hash = h.running(dir, rf)
		if rf.Hash == "" && rf.DiskHash != "" && rf.Ino != 0 && rf.Disk.Ino == rf.Ino {
			rf.Hash, rf.FromDisk = rf.DiskHash, true
		}
	}
	return rec
}

// mapName is the name of a mapping's entry in map_files: its address
// range without leading zeros.
func mapName(r string) string {
	a, b, ok := strings.Cut(r, "-")
	x, err1 := strconv.ParseUint(a, 16, 64)
	y, err2 := strconv.ParseUint(b, 16, 64)
	if !ok || err1 != nil || err2 != nil {
		return ""
	}
	return fmt.Sprintf("%x-%x", x, y)
}

// running reads the content of the copy a process runs, through the
// process: map_files for a mapping, exe for the program.
func (h *Hasher) running(dir string, rf *RunFile) string {
	key := fmt.Sprintf("run %d:%d", rf.Dev, rf.Ino)
	if rf.Ino == 0 {
		key += " " + dir + " " + rf.Path
	}
	if rf.mapping != "" {
		if s := h.sum(key, func() (io.ReadCloser, error) { return os.Open(filepath.Join(dir, "map_files", rf.mapping)) }); s != "" {
			return s
		}
	}
	exe, err := os.Readlink(filepath.Join(dir, "exe"))
	if err == nil && strings.TrimSuffix(exe, " (deleted)") == rf.Path {
		return h.sum(key, func() (io.ReadCloser, error) { return os.Open(filepath.Join(dir, "exe")) })
	}
	return ""
}

// Check looks at the files on disk again: a stat first, and a hash only
// for a file whose identity changed since the last look. It returns the
// first file whose content on disk is not what the process runs, the
// program first.
func (r *ProcRecord) Check(root string, h *Hasher) (*RunFile, bool) {
	var first *RunFile
	for _, rf := range r.Files {
		fi, err := os.Stat(filepath.Join(root, rf.Path))
		switch {
		case err != nil:
			rf.Disk, rf.DiskHash = FileID{}, ""
		case idOf(fi) != rf.Disk:
			// Another file, or changed in place: what it holds now. Here a
			// change outside an upgrade could be told apart and reported
			// (not built, D340).
			rf.Disk, rf.DiskHash = h.onDisk(root, rf.Path)
		}
		if first == nil && rf.differs() {
			first = rf
		}
	}
	return first, first != nil
}

// Differs records a process and checks it at once: what "vgw restart ike
// --replaced" asks of each IKE daemon (D340). Run as root it reads every
// running copy through the process.
func Differs(root string, pid int, h *Hasher) (*RunFile, bool) {
	return RecordProc(root, pid, h).Check(root, h)
}
