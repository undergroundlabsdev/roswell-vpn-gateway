// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Swap on Linux (D98). The operating system's own swap entry is commented
// out, and vgwd opens the partition at every start through dm-crypt with
// AES-XTS and a key read from the kernel's random generator. The key
// exists only in kernel memory, so nothing written to swap can be read
// after a restart. No crypttab entry is written: opening it is not left to
// the init system (D14).
const (
	fstabFile   = "etc/fstab"
	resumeFile  = "etc/initramfs-tools/conf.d/resume"
	swapComment = "#roswell-swap# "
	mapperDir   = "dev/mapper"
	mapperName  = "roswell-swap"
	swapCipher  = "aes-xts-plain64"
	swapKeyBits = "512" // XTS splits it: AES-256
)

// CommandTimeout is the longest any command the gateway runs may take
// when the caller gave no time limit of its own (D293). A command that
// hangs (a daemon that does not answer systemctl or vtysh) then fails
// instead of holding the daemon's lock, and with it every commit and the
// undo of a commit on trial, for ever.
const CommandTimeout = 3 * time.Minute

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, CommandTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	// After the time limit: SIGTERM first, SIGKILL ten seconds later.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("%w: it did not finish in time", err)
	}
	if err != nil {
		return out, fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return out, nil
}

func (l *Linux) path(rel string) string { return filepath.Join(l.SysRoot, rel) }

// fstabSwap returns the swap entries of fstab as (line index, source).
func fstabSwap(text string) (lines []string, idx []int, src []string) {
	lines = strings.Split(text, "\n")
	for i, ln := range lines {
		f := strings.Fields(ln)
		if len(f) >= 3 && !strings.HasPrefix(f[0], "#") && f[2] == "swap" {
			idx, src = append(idx, i), append(src, f[0])
		}
	}
	return
}

// resolve turns an fstab source into a device path.
func (l *Linux) resolve(source string) (string, error) {
	p := source
	for prefix, dir := range map[string]string{"UUID=": "by-uuid", "PARTUUID=": "by-partuuid", "LABEL=": "by-label", "PARTLABEL=": "by-partlabel"} {
		if v, ok := strings.CutPrefix(source, prefix); ok {
			p = l.path(filepath.Join("dev/disk", dir, strings.Trim(v, `"`)))
		}
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("cannot find the device for %q", source)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("cannot find the device for %q", source)
	}
	return real, nil
}

// stableName finds a name for dev that does not depend on its content: the
// partition's own identifier, the hardware path, or a volume manager name.
func (l *Linux) stableName(dev string) string {
	for _, dir := range []string{"by-partuuid", "by-id", "by-path"} {
		d := l.path(filepath.Join("dev/disk", dir))
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "dm-uuid-") && strings.Contains(e.Name(), "CRYPT") {
				continue
			}
			if t, err := filepath.EvalSymlinks(filepath.Join(d, e.Name())); err == nil && t == dev {
				return filepath.Join("/dev/disk", dir, e.Name())
			}
		}
	}
	return ""
}

// SwapAreas implements Swap.
func (l *Linux) SwapAreas(context.Context) ([]SwapArea, error) {
	b, err := os.ReadFile(l.path(fstabFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_, _, sources := fstabSwap(string(b))
	var out []SwapArea
	for _, src := range sources {
		a := SwapArea{Source: src}
		dev, err := l.resolve(src)
		switch fi, serr := os.Stat(dev); {
		case err != nil:
			a.Reason = err.Error()
		case serr != nil:
			a.Reason = "its device does not exist"
		case fi.Mode()&os.ModeDevice == 0 || fi.Mode()&os.ModeCharDevice != 0:
			a.Reason = "it is a file, not a partition or volume"
		case strings.HasPrefix(filepath.Base(dev), "zram"):
			a.Reason = "it is in memory (zram) and never reaches a disk"
		default:
			if a.Device = l.stableName(dev); a.Device == "" {
				a.Reason = "its device has no name that stays the same when its content is replaced"
			}
		}
		out = append(out, a)
	}
	return out, nil
}

// editFstab comments the entry for source out (or back in) and reports
// whether the file changed.
func (l *Linux) editFstab(source string, takeOver bool) (bool, error) {
	path := l.path(fstabFile)
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(b), "\n")
	changed := false
	for i, ln := range lines {
		if takeOver {
			f := strings.Fields(ln)
			if len(f) >= 3 && f[0] == source && f[2] == "swap" {
				lines[i], changed = swapComment+ln, true
			}
		} else if rest, ok := strings.CutPrefix(ln, swapComment); ok {
			if f := strings.Fields(rest); len(f) >= 3 && f[0] == source {
				lines[i], changed = rest, true
			}
		}
	}
	if !changed {
		return false, nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	tmp := path + ".roswell-tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")), fi.Mode().Perm()); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, path)
}

// setResume writes the hibernation setting of the boot image and rebuilds
// the image. With the swap area gone, an image still told to resume from it
// waits half a minute for it at every boot.
func (l *Linux) setResume(ctx context.Context, content string) error {
	path := l.path(resumeFile)
	cur, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) && content == "" {
		return nil
	}
	if err == nil && string(cur) == content {
		return nil
	}
	if content == "" {
		if err := os.Remove(path); err != nil {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return err
		}
	}
	_, err = l.run(ctx, "update-initramfs", "-u")
	return err
}

// TakeOverSwap implements Swap.
func (l *Linux) TakeOverSwap(ctx context.Context, a SwapArea) (SwapRecord, error) {
	if a.Device == "" {
		return SwapRecord{}, fmt.Errorf("swap area %s cannot be encrypted: %s", a.Source, a.Reason)
	}
	r := SwapRecord{Device: a.Device, Source: a.Source}
	// Only an area that really is swap is ever taken: its content is
	// about to be destroyed.
	out, err := l.run(ctx, "blkid", "-o", "export", l.path(strings.TrimPrefix(a.Device, "/")))
	if err != nil {
		return r, err
	}
	typ := ""
	for _, ln := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(ln, "TYPE="); ok {
			typ = v
		}
		if v, ok := strings.CutPrefix(ln, "UUID="); ok {
			r.UUID = v
		}
	}
	if typ != "swap" {
		return r, fmt.Errorf("%s holds %q, not swap; left alone", a.Device, typ)
	}
	if cur, err := os.ReadFile(l.path(resumeFile)); err == nil {
		r.Resume = string(cur)
	}
	if err := l.setResume(ctx, "RESUME=none\n"); err != nil {
		return r, err
	}
	if _, err := l.editFstab(a.Source, true); err != nil {
		return r, err
	}
	return r, nil
}

// DisableSwap implements Swap.
func (l *Linux) DisableSwap(ctx context.Context, a SwapArea) error {
	if dev, err := l.resolve(a.Source); err == nil && l.swapActive(dev) {
		if _, err := l.run(ctx, "swapoff", dev); err != nil {
			return err
		}
	}
	_, err := l.editFstab(a.Source, true)
	return err
}

func (l *Linux) swapActive(dev string) bool {
	b, _ := os.ReadFile(l.proc("swaps"))
	for _, ln := range strings.Split(string(b), "\n") {
		if f := strings.Fields(ln); len(f) > 0 {
			if t, err := filepath.EvalSymlinks(f[0]); err == nil && t == dev {
				return true
			}
		}
	}
	return false
}

func (l *Linux) mapped() string { return l.path(filepath.Join(mapperDir, mapperName)) }

// EncryptSwap implements Swap.
func (l *Linux) EncryptSwap(ctx context.Context, r SwapRecord) error {
	if real, err := filepath.EvalSymlinks(l.mapped()); err == nil {
		if l.swapActive(real) {
			return nil // already done since this boot
		}
	} else {
		raw, err := filepath.EvalSymlinks(l.path(strings.TrimPrefix(r.Device, "/")))
		if err != nil {
			return fmt.Errorf("swap device %s: %w", r.Device, err)
		}
		if l.swapActive(raw) {
			if _, err := l.run(ctx, "swapoff", raw); err != nil {
				return err
			}
		}
		// Encrypted swap looks like random data. Anything recognisable
		// other than swap means the partition was given another use.
		out, _ := l.run(ctx, "blkid", "-o", "value", "-s", "TYPE", raw)
		if t := strings.TrimSpace(string(out)); t != "" && t != "swap" {
			return fmt.Errorf("%s now holds %q; not used as swap", r.Device, t)
		}
		if _, err := l.run(ctx, "cryptsetup", "open", "--type", "plain", "--batch-mode",
			"--cipher", swapCipher, "--key-size", swapKeyBits, "--key-file", "/dev/urandom",
			raw, mapperName); err != nil {
			return err
		}
	}
	if _, err := l.run(ctx, "mkswap", "-q", "/dev/mapper/"+mapperName); err != nil {
		return err
	}
	_, err := l.run(ctx, "swapon", "/dev/mapper/"+mapperName)
	return err
}

// RestoreSwap implements Swap.
func (l *Linux) RestoreSwap(ctx context.Context, r SwapRecord) error {
	var errs []error
	if real, err := filepath.EvalSymlinks(l.mapped()); err == nil {
		if l.swapActive(real) {
			if _, err := l.run(ctx, "swapoff", real); err != nil {
				errs = append(errs, err)
			}
		}
		if _, err := l.run(ctx, "cryptsetup", "close", mapperName); err != nil {
			errs = append(errs, err)
		}
	}
	args := []string{"-q", "-f"}
	if r.UUID != "" {
		args = append(args, "-U", r.UUID)
	}
	if _, err := l.run(ctx, "mkswap", append(args, r.Device)...); err != nil {
		errs = append(errs, err)
	}
	if _, err := l.editFstab(r.Source, false); err != nil {
		errs = append(errs, err)
	}
	if err := l.setResume(ctx, r.Resume); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
