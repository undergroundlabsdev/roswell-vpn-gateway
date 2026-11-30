// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package snmprender

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

func TestRender(t *testing.T) {
	c, err := config.Parse([]byte(`
schema_version: 1
snmp:
  enabled: true
  contact: noc@example.com
  location: Rack 4, Row B
  managers: [10.30.10.5, "2001:db8::/64"]
  users:
    - {name: nms, auth_password: authpass-1, privacy_password: privpass-1}
    - {name: backup, auth: sha512, privacy: aes256, auth_password: "Auth#Pass2", privacy_password: "Priv#Pass2"}
`))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	text, on := Render(c)
	if !on {
		t.Fatal("SNMP that is enabled does not run")
	}
	for _, want := range []string{"agentAddress udp:161,udp6:161\n", "master agentx\nagentXSocket /var/agentx/master\nagentXPerms 0660 0750 root frr\n", "sysContact noc@example.com\n", "sysLocation Rack 4, Row B\n",
		`createUser nms SHA-256 "authpass-1" AES "privpass-1"` + "\nrouser nms priv -V all\n", `createUser backup SHA-512 "Auth#Pass2" AES-256 "Priv#Pass2"` + "\nrouser backup priv -V all\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %q in:\n%s", want, text)
		}
	}
	// Nothing that would answer SNMP version 1 or 2c, let anyone in without
	// both authentication and encryption, or let anything be set.
	for _, never := range []string{"rocommunity", "rwcommunity", "com2sec", "rwuser", " noauth", " auth -V", "MD5", "DES"} {
		if strings.Contains(text, never) {
			t.Errorf("holds %q:\n%s", never, text)
		}
	}
	c.SNMP.Enabled = false
	if _, on := Render(c); on {
		t.Error("SNMP that is disabled runs")
	}
	// What is wrong, in words.
	for bad, want := range map[string]string{
		"{enabled: true, managers: [10.0.0.1]}":                                                        "enabled without a user",
		"{enabled: true, users: [{name: a, auth_password: authpass-1, privacy_password: privpass-1}]}": "enabled without a manager",
		"{users: [{name: a, auth_password: short, privacy_password: privpass-1}]}":                     "8 to 64 characters",
		"{users: [{name: a, auth_password: 'with \"quote1', privacy_password: privpass-1}]}":           "8 to 64 characters",
		"{users: [{name: a, auth_password: 'two words', privacy_password: privpass-1}]}":               "8 to 64 characters",
		"{users: [{name: a, auth_password: samepass-1, privacy_password: samepass-1}]}":                "must differ",
		"{users: [{name: a, auth: md5, auth_password: authpass-1, privacy_password: privpass-1}]}":     "sha256, sha384 or sha512",
		"{users: [{name: a, privacy: des, auth_password: authpass-1, privacy_password: privpass-1}]}":  "aes128 or aes256",
		"{users: [{name: 'a b', auth_password: authpass-1, privacy_password: privpass-1}]}":            "must begin with a letter",
		"{managers: [10.0.0.1/8]}":                  "did you mean 10.0.0.0/8",
		"{managers: [monitor.example]}":             "is not an address or a network",
		"{location: \"here\\nrocommunity public\"}": "the location may have",
	} {
		c, err := config.Parse([]byte("schema_version: 1\nsnmp: " + bad + "\n"))
		if err != nil {
			t.Fatalf("%s: %v", bad, err)
		}
		got := ""
		for _, p := range c.Validate() {
			got += p.String() + "; "
		}
		if !strings.Contains(got, want) {
			t.Errorf("%s: %s", bad, got)
		}
	}
}
