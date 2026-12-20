// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"roswell-vpn-gateway/internal/watch"
)

// The SNMP daemon (D244) is the distribution's snmpd, run by the watchdog
// (D315) with the gateway's own file and none of the distribution's. The
// distribution's service is masked when the package is installed.
const (
	snmpProgram = "/usr/sbin/snmpd"
	snmpConf    = "/etc/roswell/snmp/snmpd.conf"
	// Where sub-agents join the daemon.
	snmpAgentXDir = "/var/agentx"
)

// snmpArgv is how the watchdog runs it: in the foreground, as the
// distribution's service did, with the gateway's file alone.
var snmpArgv = []string{snmpProgram, "-LOw", "-u", "Debian-snmp", "-g", "Debian-snmp", "-I", "-smux,mteTrigger,mteTriggerConf", "-f", "-C", "-c", snmpConf}

// ApplySNMP implements Routing.
func (l *Linux) ApplySNMP(ctx context.Context, conf string, on bool) (bool, error) {
	path := l.path(snmpConf)
	if !on {
		// Not configured: it must not answer anybody.
		changed, err := l.wantDaemon(watch.Daemon{Name: "snmpd"})
		if err != nil {
			return false, err
		}
		if _, err := os.Stat(path); err == nil {
			_ = os.Remove(path)
			changed = true
		}
		return changed, nil
	}
	if !l.installed(snmpProgram) {
		return false, fmt.Errorf("SNMP is enabled, but the SNMP daemon is not installed on this gateway (package snmpd)")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	if err := writeIfChanged(path, []byte(conf), 0o600); err != nil {
		return false, err
	}
	// The file holds the users' passphrases: nobody but root reads it.
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	// The directory of the socket on which the routing daemon's SNMP
	// module joins (D246): for root and the routing daemon's group alone.
	if g, err := user.LookupGroup(frrUserName); err == nil {
		gid, _ := strconv.Atoi(g.Gid)
		dir := l.path(snmpAgentXDir)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return false, err
		}
		if err := os.Chown(dir, 0, gid); err != nil {
			return false, err
		}
		if err := os.Chmod(dir, 0o750); err != nil {
			return false, err
		}
	}
	// It reads the users only at its start, and keeps their keys by
	// itself afterwards: the watchdog restarts it when the file changes and
	// takes out what it kept of users first (a user that is no longer
	// configured must not stay). Its engine ID and boot count stay.
	return l.wantDaemon(watch.Daemon{Name: "snmpd", Argv: snmpArgv, Stamp: stamp(conf), Prepare: watch.PrepareSNMPUsers})
}
