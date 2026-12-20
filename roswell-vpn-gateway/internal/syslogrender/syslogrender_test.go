// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package syslogrender

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

// The rsyslog file (D319): the journal read from where it stopped; one
// forwarding action per server, each with its own queue on disk; TLS with
// the server's CA and name checked.
func TestRender(t *testing.T) {
	c := config.New()
	if _, on := Render(c); on {
		t.Fatal("on with no syslog")
	}
	c.Syslog = &config.Syslog{Enabled: true, Servers: []config.SyslogServer{
		{Address: "logs.lab.test", TrustedCA: "lab-ca"},
		{Address: "172.30.10.5", Transport: config.SyslogUDP},
	}}
	conf, on := Render(c)
	if !on {
		t.Fatal("off")
	}
	for _, want := range []string{
		`module(load="imjournal" StateFile="imjournal.state" IgnorePreviousMessages="on")`,
		`global(workDirectory="/var/spool/roswell-rsyslog")`,
		`target="logs.lab.test" port="6514" protocol="tcp"`,
		`StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name" StreamDriverPermittedPeers="logs.lab.test"`,
		`streamDriver.CAFile="/etc/roswell/syslog/ca-1.pem"`,
		`queue.filename="server-1"`,
		`target="172.30.10.5" port="514" protocol="udp"`,
		`queue.filename="server-2"`,
		`queue.maxDiskSpace="100m"`,
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("the file lacks %q:\n%s", want, conf)
		}
	}
	if strings.Count(conf, "StreamDriver=") != 1 {
		t.Errorf("TLS on a UDP server:\n%s", conf)
	}
	if got := CAFiles(c); len(got) != 1 || got["/etc/roswell/syslog/ca-1.pem"] != "lab-ca" {
		t.Errorf("CA files: %v", got)
	}
	c.Syslog.Enabled = false
	if _, on := Render(c); on {
		t.Error("on while disabled")
	}
}
