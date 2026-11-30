// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package safefile is how the gateway's processes write a file (D293):
// all of it or none of it, on disk before the call returns, and never
// through a symbolic or hard link that somebody else put in its place.
//
// Root writes into directories that other users own (/etc/frr belongs to
// the routing daemon's user, /var/lib/snmp to the SNMP daemon's). Such a
// user can put a link where the file, or a temporary file next to it, is
// to be: a write, a chmod or a chown by name would then reach whatever the
// link points at. Here the new content goes into a file that did not exist
// before (O_EXCL, a random name), its mode and owner are set on the open
// file, and it is renamed over the path: a rename replaces a link, never
// what the link points at.
package safefile

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Keep is the uid or gid that says: as it is (the process's own for a new
// file).
const Keep = -1

// Write replaces the file at path with data, with the mode given and the
// process's owner.
func Write(path string, data []byte, mode os.FileMode) error {
	return WriteOwned(path, data, mode, Keep, Keep)
}

// WriteOwned replaces the file at path with data, with the mode and the
// owner given.
func WriteOwned(path string, data []byte, mode os.FileMode, uid, gid int) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // nothing there after a successful rename
	fail := func(err error) error {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return fail(err)
	}
	if uid != Keep || gid != Keep {
		if err := tmp.Chown(uid, gid); err != nil {
			return fail(err)
		}
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// Read returns the content of the regular file at path. A link, or
// anything that is not a regular file, reads as not there (os.ErrNotExist):
// what it points at is never read.
func Read(path string) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// Owner returns the uid and gid of the regular file at path, or Keep when
// there is none.
func Owner(path string) (uid, gid int) {
	f, err := openRegular(path)
	if err != nil {
		return Keep, Keep
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return Keep, Keep
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Keep, Keep
	}
	return int(st.Uid), int(st.Gid)
}

// WriteIfChanged writes data to path unless the file there holds it
// already; either way the file ends with the mode and owner given (uid
// and gid may be Keep). It reports whether the content was written.
func WriteIfChanged(path string, data []byte, mode os.FileMode, uid, gid int) (bool, error) {
	if f, err := openRegular(path); err == nil {
		cur, rerr := io.ReadAll(f)
		if rerr == nil && bytes.Equal(cur, data) {
			// Mode and owner set on the open file: not through a name
			// that may have changed since it was opened.
			err := f.Chmod(mode)
			if err == nil && (uid != Keep || gid != Keep) {
				err = f.Chown(uid, gid)
			}
			f.Close()
			return false, err
		}
		f.Close()
	}
	return true, WriteOwned(path, data, mode, uid, gid)
}

// openRegular opens path for reading if it is a regular file with one
// name: not through a link, not a device or a FIFO (which could block),
// not a hard link to some other file.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || st.Nlink != 1 {
		f.Close()
		return nil, os.ErrNotExist
	}
	return f, nil
}
