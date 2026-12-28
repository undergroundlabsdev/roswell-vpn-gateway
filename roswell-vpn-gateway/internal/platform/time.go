// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The gateway's time servers (D372). chrony runs with the product's own
// configuration file, /etc/chrony/roswell.conf, which the package ships
// and a drop-in of chrony's service names: Debian's settings without
// Debian's pool and without the time servers of DHCP. That file reads one
// directory for its sources, where vgwd writes the gateway's: the ntp.org
// pool when nothing is set, the admin's servers in place of it, or none.
// Debian's own /etc/chrony/chrony.conf is not changed, and is in use again
// once the package is removed.

// TimeSync is what the gateway gives chrony. The zero value is the
// default: the ntp.org pool.
type TimeSync struct {
	// Servers are the admin's time servers, in place of the pool.
	Servers []string `json:"servers,omitempty"`
	// Off: no time server at all.
	Off bool `json:"off,omitempty"`
}

// Time sets the gateway's time servers.
type Time interface {
	// ApplyTime gives chrony the time servers, and returns what it did, in
	// words. It changes nothing when chrony has them already.
	ApplyTime(ctx context.Context, t TimeSync) ([]string, error)
	// ApplyTimeZone makes zone the system's time zone (D389), and reports
	// whether that changed it. zone is a name of the time zone database
	// that the system has.
	ApplyTimeZone(ctx context.Context, zone string) (bool, error)
}

const (
	// ChronySourcesFile is the gateway's sources file, in the directory
	// that the product's chrony.conf reads (packaging/chrony/roswell.conf).
	ChronySourcesFile = "etc/chrony/roswell.d/gateway.sources"
	// LegacySetupSources is where the setup wizard of the releases before
	// D372 wrote its time servers, beside Debian's pool.
	LegacySetupSources = "etc/chrony/sources.d/roswell-setup.sources"
	// SetupTimeFile, in the state directory, keeps the setup wizard's
	// choice until vgwd puts it into the gateway's section.
	SetupTimeFile = "setup-time.json"
	// defaultPool is the ntp.org pool (config.DefaultTimePool).
	defaultPool = "pool.ntp.org"
)

const chronySourcesHead = "# Written by the Roswell VPN Gateway (vgwd) from the configuration: Management, Time Servers.\n" +
	"# Do not change this file. vgwd writes it again at each commit (D372).\n"

// ChronySources returns the sources file for the time servers. A name of
// the NTP Pool Project is a pool, which gives several servers; any other
// name or address is one server.
func ChronySources(t TimeSync) string {
	var b strings.Builder
	b.WriteString(chronySourcesHead)
	switch {
	case t.Off:
		b.WriteString("# Time servers are off: chrony has no source.\n")
	case len(t.Servers) == 0:
		fmt.Fprintf(&b, "pool %s iburst\n", defaultPool)
	default:
		for _, s := range t.Servers {
			kind := "server"
			if s == defaultPool || strings.HasSuffix(s, "."+defaultPool) {
				kind = "pool"
			}
			fmt.Fprintf(&b, "%s %s iburst\n", kind, s)
		}
	}
	return b.String()
}

// SetupSourcesOfEarlierRelease returns the time servers that the setup
// wizard of a release before D372 wrote, or nil when there are none.
func (l *Linux) SetupSourcesOfEarlierRelease() []string {
	b, err := os.ReadFile(l.path(LegacySetupSources))
	if err != nil {
		return nil
	}
	var out []string
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Fields(ln)
		if len(f) >= 2 && (f[0] == "server" || f[0] == "pool") {
			out = append(out, f[1])
		}
	}
	return out
}

// ApplyTime implements Time. While nothing is set, the time servers of the
// setup wizard of an earlier release stay in use: they were the admin's
// choice. A setting replaces them, and their file is deleted.
func (l *Linux) ApplyTime(ctx context.Context, t TimeSync) ([]string, error) {
	var notes []string
	legacy := l.path(LegacySetupSources)
	if old := l.SetupSourcesOfEarlierRelease(); len(old) > 0 && !t.Off && len(t.Servers) == 0 {
		t = TimeSync{Servers: old}
	} else if err := os.Remove(legacy); err == nil {
		notes = append(notes, "the time servers of the setup wizard of an earlier release are replaced. Their file is deleted")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return notes, fmt.Errorf("time servers: %w", err)
	}
	text := ChronySources(t)
	path := l.path(ChronySourcesFile)
	if old, err := os.ReadFile(path); err == nil && string(old) == text {
		return notes, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return notes, fmt.Errorf("time servers: %w", err)
	}
	if err := writeFileAtomic(path, []byte(text), 0o644); err != nil {
		return notes, fmt.Errorf("time servers: %w", err)
	}
	switch {
	case t.Off:
		notes = append(notes, "time servers are off. chrony has no source")
	case len(t.Servers) == 0:
		notes = append(notes, "the time servers are the ntp.org pool, "+defaultPool)
	default:
		notes = append(notes, "the time servers are "+strings.Join(t.Servers, ", "))
	}
	// chronyd reads the directory again; one that does not answer is
	// started again if it runs, and reads the file at its next start.
	if _, err := l.run(ctx, "chronyc", "reload", "sources"); err != nil {
		if _, err := l.run(ctx, "systemctl", "try-restart", "chrony.service"); err != nil {
			notes = append(notes, "chrony did not read the time servers now. It reads them when it starts")
		}
	}
	return notes, nil
}

// TimeStatus is what chrony does now.
type TimeStatus struct {
	// Known: chrony answered.
	Known bool
	// Follows is the address of the time server the clock follows, or empty.
	Follows string
	// Sources is how many time servers chrony has.
	Sources int
}

// TimeNow asks chrony which server the clock follows.
func (l *Linux) TimeNow(ctx context.Context) TimeStatus {
	out, err := l.run(ctx, "chronyc", "-n", "-c", "sources")
	if err != nil {
		return TimeStatus{}
	}
	st := TimeStatus{Known: true}
	for _, ln := range strings.Split(string(out), "\n") {
		f := strings.Split(ln, ",")
		if len(f) < 3 || f[0] != "^" {
			continue
		}
		st.Sources++
		if f[1] == "*" {
			st.Follows = f[2]
		}
	}
	return st
}

// SaveSetupTimeChoice keeps the setup wizard's choice for vgwd, readable by
// root alone.
func (l *Linux) SaveSetupTimeChoice(t TimeSync) error {
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(l.StateDir, 0o700); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(l.StateDir, SetupTimeFile), append(b, '\n'), 0o600)
}

// SetupTimeChoice returns the setup wizard's choice, if one waits.
func (l *Linux) SetupTimeChoice() (TimeSync, bool) {
	var t TimeSync
	b, err := os.ReadFile(filepath.Join(l.StateDir, SetupTimeFile))
	if err != nil || json.Unmarshal(b, &t) != nil {
		return TimeSync{}, false
	}
	return t, true
}

// ForgetSetupTimeChoice deletes the setup wizard's choice once vgwd has it.
func (l *Linux) ForgetSetupTimeChoice() error {
	if err := os.Remove(filepath.Join(l.StateDir, SetupTimeFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// ApplyTimeZone implements Time: /etc/localtime becomes a link to the
// zone's file, put in place in one step, and /etc/timezone, where the
// system has that file, holds the name. It asks no other program: systemd reads the link by
// itself, and so do the gateway's own programs (package localzone).
func (l *Linux) ApplyTimeZone(_ context.Context, zone string) (bool, error) {
	if zone == l.TimeZone() {
		if _, err := os.Readlink(l.path(filepath.Join("etc", "localtime"))); err == nil {
			return false, nil
		}
	}
	// A name that leads out of the zone files is no zone, whoever calls.
	if zone == "" || strings.HasPrefix(zone, "/") || strings.Contains(zone, "..") {
		return false, fmt.Errorf("%q is not the name of a time zone", zone)
	}
	file := filepath.Join("/usr/share/zoneinfo", zone)
	if st, err := os.Stat(l.path(file)); err != nil || !st.Mode().IsRegular() {
		return false, fmt.Errorf("this system does not have the time zone %s", zone)
	}
	link := l.path(filepath.Join("etc", "localtime"))
	next := link + ".roswell"
	_ = os.Remove(next)
	if err := os.Symlink(file, next); err != nil {
		return false, err
	}
	if err := os.Rename(next, link); err != nil {
		_ = os.Remove(next)
		return false, err
	}
	// The file with the name, where the system keeps one (Debian 13 does
	// not): it must not say another zone than the link.
	name := l.path(filepath.Join("etc", "timezone"))
	if _, err := os.Stat(name); err == nil {
		_ = os.WriteFile(name, []byte(zone+"\n"), 0o644)
	}
	return true, nil
}

// ZoneNames lists the time zones that the system has, UTC first, from its
// time zone files. It asks no other program, so the gateway's own daemon
// can call it from inside its confinement.
func (l *Linux) ZoneNames() []string {
	root := l.path(filepath.Join("usr", "share", "zoneinfo"))
	var zones []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if strings.Contains(rel, "/") && !strings.HasPrefix(rel, "posix/") && !strings.HasPrefix(rel, "right/") && !strings.HasPrefix(rel, "Etc/") {
			zones = append(zones, rel)
		}
		return nil
	})
	sort.Strings(zones)
	return append([]string{"UTC"}, zones...)
}
