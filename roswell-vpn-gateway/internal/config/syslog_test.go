// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

// Remote syslog (D319): up to two servers; TLS by default, which needs a
// trusted CA; the defaults written out; what is wrong said.
func TestSyslog(t *testing.T) {
	c, err := Parse([]byte(`
syslog:
  enabled: true
  servers:
    - address: logs.lab.test
      trusted_ca: lab-ca
    - address: 172.30.10.5
      transport: udp
`))
	if err != nil {
		t.Fatal(err)
	}
	if ps := said(c); ps != "" {
		t.Fatalf("%s", ps)
	}
	s := c.Syslog.Servers
	if s[0].TransportOf() != SyslogTLS || s[0].PortOf() != 6514 || s[0].NameOf() != "logs.lab.test" || s[1].PortOf() != 514 {
		t.Errorf("defaults: %+v", s)
	}
	for text, want := range map[string]string{
		"syslog:\n  enabled: true\n": "no server",
		"syslog:\n  enabled: true\n  servers:\n    - address: a.test\n      trusted_ca: x\n    - address: b.test\n      trusted_ca: x\n    - address: c.test\n      trusted_ca: x\n": "the maximum is two servers",
		"syslog:\n  enabled: true\n  servers:\n    - address: a.test\n":                                          "a trusted CA",
		"syslog:\n  enabled: true\n  servers:\n    - address: a.test\n      transport: smtp\n":                   "tls, tcp or udp",
		"syslog:\n  enabled: true\n  servers:\n    - address: \"a b\"\n      transport: tcp\n":                   "not an address or a host name",
		"syslog:\n  enabled: true\n  servers:\n    - address: a.test\n      transport: tcp\n      port: 70000\n": "port",
	} {
		c, err := Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if ps := said(c); !strings.Contains(ps, want) {
			t.Errorf("%q: %q, want %q", text, ps, want)
		}
	}
}
