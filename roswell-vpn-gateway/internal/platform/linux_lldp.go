// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"roswell-vpn-gateway/internal/watch"
)

// linkSpeed reads what a card says about its link: the speed in Mbit/s
// and the duplex. A card that does not say (a virtual one, or one without
// link) gives 0 and "".
func (l *Linux) linkSpeed(device string) (speed int, duplex string) {
	if strings.ContainsAny(device, "/ \t\n") || device == "" {
		return 0, ""
	}
	if b, err := os.ReadFile(l.path("/sys/class/net/" + device + "/speed")); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
			speed = n
		}
	}
	if b, err := os.ReadFile(l.path("/sys/class/net/" + device + "/duplex")); err == nil {
		switch d := strings.TrimSpace(string(b)); d {
		case "full", "half", "unknown":
			duplex = d
		}
	}
	return speed, duplex
}

// The LLDP daemon (D247) is the distribution's lldpd, run by the watchdog
// (D315), with one file of the gateway's in the directory it reads its
// settings from. The distribution's service is masked when the package is
// installed.
const (
	lldpProgram = "/usr/sbin/lldpd"
	lldpConf    = "/etc/lldpd.d/roswell.conf"
)

// lldpArgv: in the foreground, as the distribution's service has it.
var lldpArgv = []string{lldpProgram, "-d"}

// ApplyLLDP implements Routing.
func (l *Linux) ApplyLLDP(ctx context.Context, conf string, on bool) (bool, error) {
	path := l.path(lldpConf)
	if !on {
		changed, err := l.wantDaemon(watch.Daemon{Name: "lldpd"})
		if err != nil {
			return false, err
		}
		if _, err := os.Stat(path); err == nil {
			_ = os.Remove(path)
			changed = true
		}
		return changed, nil
	}
	if !l.installed(lldpProgram) {
		return false, fmt.Errorf("LLDP is enabled, but the LLDP daemon is not installed on this gateway (package lldpd)")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	if err := writeIfChanged(path, []byte(conf), 0o644); err != nil {
		return false, err
	}
	// It reads its settings at its start: the watchdog restarts it when they
	// change.
	return l.wantDaemon(watch.Daemon{Name: "lldpd", Argv: lldpArgv, Stamp: stamp(conf)})
}

// LLDPNeighbors implements Routing.
func (l *Linux) LLDPNeighbors(ctx context.Context) (string, error) {
	if _, err := os.Stat(l.path(lldpConf)); err != nil {
		return "", nil
	}
	out, err := l.run(ctx, "lldpcli", "-f", "json0", "show", "neighbors", "details")
	if err != nil {
		return "", fmt.Errorf("the LLDP daemon does not answer: %s", strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
