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

// Swap on Linux (D98, D327). The operating system's own swap entry is
// commented out and the area is handed to systemd's own encrypted swap: a
// line in /etc/crypttab opens it at every boot through dm-crypt with
// AES-XTS and a key read from the kernel's random generator, and makes
// swap on it; a line in /etc/fstab switches the mapped device on. The key
// exists only in kernel memory, so nothing written to swap can be read
// after a restart. The fstab line also keeps systemd's discovery of GPT
// swap partitions (systemd-gpt-auto-generator) from claiming the raw area
// as plain swap, which it did while vgwd opened the area itself (D120).
const (
	fstabFile    = "etc/fstab"
	crypttabFile = "etc/crypttab"
	resumeFile   = "etc/initramfs-tools/conf.d/resume"
	swapComment  = "#roswell-swap# "
	mapperDir    = "dev/mapper"
	mapperName   = "roswell-swap"
	// The crypttab options: plain dm-crypt (no header, nothing to find on
	// the disk), AES-XTS with a 512-bit key (XTS splits it: AES-256), and
	// swap made on the mapped device at every open.
	swapOptions = "plain,cipher=aes-xts-plain64,size=512,swap"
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
	cmd.Env = commandEnv(name, os.Environ())
	// After the time limit: SIGTERM first, SIGKILL ten seconds later.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("%w: it did not finish in the time limit", err)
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
	return true, writeAtomic(path, strings.Join(lines, "\n"), fi.Mode().Perm())
}

// setResume writes the hibernation setting of the boot image and, with
// rebuild, rebuilds the image. With the swap area gone, an image still told
// to resume from it waits half a minute for it at every boot.
func (l *Linux) setResume(ctx context.Context, content string, rebuild bool) error {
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
	if !rebuild {
		return nil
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
		return r, fmt.Errorf("%s contains %q, not swap. The gateway does not change it", a.Device, typ)
	}
	if r.Name, err = l.cryptName(a.Device); err != nil {
		return r, err
	}
	if cur, err := os.ReadFile(l.path(resumeFile)); err == nil {
		r.Resume = string(cur)
	}
	if err := l.setResume(ctx, "RESUME=none\n", true); err != nil {
		return r, err
	}
	if _, err := l.editFstab(a.Source, true); err != nil {
		return r, err
	}
	if _, err := l.writeSwapLines(r); err != nil {
		return r, err
	}
	// The area as plain swap goes off before systemd opens it encrypted.
	if raw, err := filepath.EvalSymlinks(l.path(strings.TrimPrefix(a.Device, "/"))); err == nil && l.swapActive(raw) {
		if _, err := l.run(ctx, "swapoff", raw); err != nil {
			return r, err
		}
	}
	if _, err := l.run(ctx, "systemctl", "daemon-reload"); err != nil {
		return r, err
	}
	_, err = l.run(ctx, "systemctl", "start", cryptUnit(r.name()), swapUnit(r.name()))
	return r, err
}

// name is the device mapper name of the area; a record from before D327
// has none, and its area was opened as roswell-swap.
func (r SwapRecord) name() string {
	if r.Name == "" {
		return mapperName
	}
	return r.Name
}

// cryptUnit and swapUnit are the units systemd makes from the crypttab and
// fstab lines of a mapper name ("-" is escaped in unit names).
func cryptUnit(name string) string {
	return "systemd-cryptsetup@" + strings.ReplaceAll(name, "-", `\x2d`) + ".service"
}

func swapUnit(name string) string {
	return "dev-mapper-" + strings.ReplaceAll(name, "-", `\x2d`) + ".swap"
}

// cryptName is the mapper name for the area: the one crypttab already has
// for it, or roswell-swap, roswell-swap-2 and so on, the first that is
// free.
func (l *Linux) cryptName(device string) (string, error) {
	b, err := os.ReadFile(l.path(crypttabFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	used := map[string]bool{}
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if f[1] == device {
			return f[0], nil
		}
		used[f[0]] = true
	}
	name := mapperName
	for i := 2; used[name]; i++ {
		name = fmt.Sprintf("%s-%d", mapperName, i)
	}
	return name, nil
}

// writeSwapLines puts the crypttab and fstab lines of the area in place
// where they are missing, and reports whether a file changed.
func (l *Linux) writeSwapLines(r SwapRecord) (bool, error) {
	name := r.name()
	c1, err := l.ensureLine(crypttabFile,
		func(f []string) bool { return f[0] == name },
		fmt.Sprintf("%s %s /dev/urandom %s", name, r.Device, swapOptions))
	if err != nil {
		return false, err
	}
	c2, err := l.ensureLine(fstabFile,
		func(f []string) bool { return f[0] == "/dev/mapper/"+name },
		fmt.Sprintf("/dev/mapper/%s none swap sw 0 0", name))
	return c1 || c2, err
}

// ensureLine adds line to the file at rel unless a line that is not a
// comment matches already. A file that does not exist is made (mode 0644).
func (l *Linux) ensureLine(rel string, match func([]string) bool, line string) (bool, error) {
	path := l.path(rel)
	b, err := os.ReadFile(path)
	mode := os.FileMode(0o644)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return false, err
	default:
		fi, err := os.Stat(path)
		if err != nil {
			return false, err
		}
		mode = fi.Mode().Perm()
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if f := strings.Fields(ln); len(f) > 0 && !strings.HasPrefix(f[0], "#") && match(f) {
			return false, nil
		}
	}
	text := string(b)
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return true, writeAtomic(path, text+line+"\n", mode)
}

// removeLines takes the lines that match out of the file at rel. A
// crypttab left empty is removed: there was none before the product's.
func (l *Linux) removeLines(rel string, match func([]string) bool) error {
	path := l.path(rel)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var keep []string
	changed := false
	for _, ln := range strings.SplitAfter(string(b), "\n") {
		if f := strings.Fields(ln); len(f) > 0 && !strings.HasPrefix(f[0], "#") && match(f) {
			changed = true
			continue
		}
		keep = append(keep, ln)
	}
	if !changed {
		return nil
	}
	text := strings.Join(keep, "")
	if text == "" && rel == crypttabFile {
		return os.Remove(path)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	return writeAtomic(path, text, fi.Mode().Perm())
}

func writeAtomic(path, text string, mode os.FileMode) error {
	tmp := path + ".roswell-tmp"
	if err := os.WriteFile(tmp, []byte(text), mode); err != nil {
		return err
	}
	// WriteFile leaves the mode of a file that was there; a left-over
	// temporary file must not pass its own on.
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// EnsureSwap implements Swap.
func (l *Linux) EnsureSwap(ctx context.Context, r SwapRecord) (bool, error) {
	changed, err := l.writeSwapLines(r)
	if err != nil || !changed {
		return false, err
	}
	_, err = l.run(ctx, "systemctl", "daemon-reload")
	return true, err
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

func (l *Linux) mapped(name string) string { return l.path(filepath.Join(mapperDir, name)) }

// SwapOn implements Swap.
func (l *Linux) SwapOn(r SwapRecord) bool {
	real, err := filepath.EvalSymlinks(l.mapped(r.name()))
	return err == nil && l.swapActive(real)
}

// RestoreSwap implements Swap.
func (l *Linux) RestoreSwap(ctx context.Context, r SwapRecord) error {
	var errs []error
	name := r.name()
	if real, err := filepath.EvalSymlinks(l.mapped(name)); err == nil {
		if l.swapActive(real) {
			if _, err := l.run(ctx, "swapoff", real); err != nil {
				errs = append(errs, err)
			}
		}
		if _, err := l.run(ctx, "cryptsetup", "close", name); err != nil {
			errs = append(errs, err)
		}
	}
	if err := l.removeLines(crypttabFile, func(f []string) bool { return f[0] == name }); err != nil {
		errs = append(errs, err)
	}
	if err := l.removeLines(fstabFile, func(f []string) bool { return f[0] == "/dev/mapper/"+name }); err != nil {
		errs = append(errs, err)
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
	// The earlier hibernation setting goes back, but the boot image is not
	// rebuilt (D339): the undo runs in vgwd, which is confined (D297), and
	// update-initramfs runs every package's hooks and writes /boot. The
	// image keeps RESUME=none until it is next rebuilt (a kernel update,
	// or an admin's update-initramfs -u), which costs nothing: the area was
	// made again just now and holds no image to resume from.
	if err := l.setResume(ctx, r.Resume, false); err != nil {
		errs = append(errs, err)
	}
	if _, err := l.run(ctx, "systemctl", "daemon-reload"); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
