// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"roswell-vpn-gateway/internal/syslogrender"
	"roswell-vpn-gateway/internal/watch"
)

// syslogProgram is Debian's rsyslog daemon, run by the watchdog (D315, D319).
const syslogProgram = "/usr/sbin/rsyslogd"

// syslogArgv runs it in the foreground with the gateway's file alone and
// no pid file.
var syslogArgv = []string{syslogProgram, "-n", "-f", syslogrender.File, "-iNONE"}

// ApplySyslog implements Routing: the file, the servers' trusted CAs (by
// path) and the queue's directory, all root's alone; the watchdog runs the
// daemon. Off, the daemon stops and the files go; a queue that waits is
// kept.
func (l *Linux) ApplySyslog(ctx context.Context, conf string, cas map[string][]byte, on bool) (bool, error) {
	dir := l.path(syslogrender.Dir)
	if !on {
		changed, err := l.wantDaemon(watch.Daemon{Name: "rsyslogd"})
		if err != nil {
			return false, err
		}
		if _, err := os.Stat(dir); err == nil {
			if err := os.RemoveAll(dir); err != nil {
				return changed, err
			}
			changed = true
		}
		return changed, nil
	}
	if !l.installed(syslogProgram) {
		return false, errors.New("remote syslog is enabled, but the syslog daemon is not installed on this gateway (package rsyslog)")
	}
	for _, d := range []string{dir, l.path(syslogrender.WorkDir)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return false, err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return false, err
		}
	}
	// What the daemon reads: changed, it is restarted.
	all := conf
	keep := map[string]bool{"rsyslog.conf": true}
	paths := make([]string, 0, len(cas))
	for p := range cas {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if filepath.Dir(p) != syslogrender.Dir {
			return false, fmt.Errorf("not a file of the syslog daemon: %s", p)
		}
		if err := writeIfChanged(l.path(p), cas[p], 0o600); err != nil {
			return false, err
		}
		keep[filepath.Base(p)] = true
		all += "\n" + p + "\n" + string(cas[p])
	}
	if err := writeIfChanged(l.path(syslogrender.File), []byte(conf), 0o600); err != nil {
		return false, err
	}
	// A CA of a server no longer named goes.
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	for _, e := range entries {
		if !keep[e.Name()] && strings.HasSuffix(e.Name(), ".pem") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return l.wantDaemon(watch.Daemon{Name: "rsyslogd", Argv: syslogArgv, Stamp: stamp(all)})
}
