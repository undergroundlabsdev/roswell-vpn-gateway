// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package syslogrender writes the file of the syslog daemon (rsyslog) that
// sends the gateway's log to the servers of the configuration (D319). The
// daemon reads the system journal, from where it stopped, and keeps what a
// server cannot take yet in a queue on disk, one per server.
package syslogrender

import (
	"fmt"
	"strings"

	"roswell-vpn-gateway/internal/config"
)

// The daemon's places.
const (
	Dir     = "/etc/roswell/syslog"
	File    = Dir + "/rsyslog.conf"
	WorkDir = "/var/spool/roswell-rsyslog"
)

// caFile is the file of the n-th server's trusted CA (from 1).
func caFile(n int) string { return fmt.Sprintf("%s/ca-%d.pem", Dir, n) }

// Render returns the file, and whether the log is sent at all.
func Render(c *config.Config) (string, bool) {
	if !c.Syslog.On() {
		return "", false
	}
	var b strings.Builder
	b.WriteString("# Roswell VPN Gateway: remote syslog (D319). Written by vgwd; do not edit.\n")
	fmt.Fprintf(&b, "global(workDirectory=%q)\n", WorkDir)
	b.WriteString(`module(load="imjournal" StateFile="imjournal.state" IgnorePreviousMessages="on")` + "\n")
	for i, s := range c.Syslog.Servers {
		n := i + 1
		proto := "tcp"
		if s.TransportOf() == config.SyslogUDP {
			proto = "udp"
		}
		fmt.Fprintf(&b, "\n# Server %d\naction(type=\"omfwd\" target=%q port=\"%d\" protocol=%q template=\"RSYSLOG_SyslogProtocol23Format\"\n", n, s.Address, s.PortOf(), proto)
		if s.TransportOf() == config.SyslogTLS {
			fmt.Fprintf(&b, "  StreamDriver=\"gtls\" StreamDriverMode=\"1\" StreamDriverAuthMode=\"x509/name\" StreamDriverPermittedPeers=%q\n", s.NameOf())
			fmt.Fprintf(&b, "  streamDriver.CAFile=%q\n", caFile(n))
		}
		fmt.Fprintf(&b, "  queue.type=\"LinkedList\" queue.filename=\"server-%d\" queue.maxDiskSpace=\"100m\" queue.saveOnShutdown=\"on\"\n", n)
		b.WriteString("  action.resumeRetryCount=\"-1\" action.resumeInterval=\"30\")\n")
	}
	return b.String(), true
}

// CAFiles names, for each server over TLS, the file of its trusted CA and
// the PKI's name of that CA.
func CAFiles(c *config.Config) map[string]string {
	out := map[string]string{}
	if !c.Syslog.On() {
		return out
	}
	for i, s := range c.Syslog.Servers {
		if s.TransportOf() == config.SyslogTLS {
			out[caFile(i+1)] = s.TrustedCA
		}
	}
	return out
}
