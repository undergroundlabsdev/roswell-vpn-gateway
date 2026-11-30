// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"errors"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

// A commit gives the syslog daemon its file and the servers' trusted CAs
// (D319); a trusted CA that cannot be had is reported.
func TestApplySyslog(t *testing.T) {
	e, f, _, c, st := setup(t)
	c.Syslog = &config.Syslog{Enabled: true, Servers: []config.SyslogServer{{Address: "logs.lab.test", TrustedCA: "lab-ca"}}}
	e.TrustedCA = func(name string) ([]byte, error) {
		if name == "lab-ca" {
			return []byte("PEM of lab-ca"), nil
		}
		return nil, errors.New("no such trusted CA")
	}
	if _, err := e.Apply(context.Background(), c, st); err != nil {
		t.Fatal(err)
	}
	if !f.SyslogOn || !strings.Contains(f.Syslog, "logs.lab.test") || string(f.SyslogCAs["/etc/roswell/syslog/ca-1.pem"]) != "PEM of lab-ca" {
		t.Errorf("on %v, CAs %v\n%s", f.SyslogOn, f.SyslogCAs, f.Syslog)
	}
	c.Syslog.Servers[0].TrustedCA = "gone"
	report, err := e.Apply(context.Background(), c, st)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(report, "\n"), `trusted CA "gone"`) {
		t.Errorf("not reported: %v", report)
	}
	c.Syslog = nil
	if _, err := e.Apply(context.Background(), c, st); err != nil || f.SyslogOn {
		t.Errorf("still on: %v", err)
	}
}
