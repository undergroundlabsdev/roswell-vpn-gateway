// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

const steerSystem = `
schema_version: 2
gateways:
  - uuid: 11111111-1111-4111-8111-111111111111
    name: gw1
    management:
      hostname: gw1
      addresses: [192.0.2.11/24]
      gateways: [192.0.2.1]
      static_routes:
        - {destination: 198.51.100.0/24, gateway: 192.0.2.2, comment: x}
      dns_servers: [192.0.2.53]
      dns_search: [example.net]
`

func mustParse(t *testing.T, text string) *Config {
	t.Helper()
	c, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// F25 (D361): while logins go to a RADIUS or TACACS+ server, what decides
// which host that is belongs to the superuser: routes, gateways, name
// servers, and the networks the management interfaces are in.
func TestSteeringIsASuperusersWithRADIUSOrTACACS(t *testing.T) {
	radius := strings.NewReplacer("tacacs:", "radius:", "    accounting: true\n", "").Replace(tacacsText)
	for name, auth := range map[string]string{"RADIUS": radius, "TACACS+": tacacsText, "none": "", "off": strings.Replace(tacacsText, "enabled: true", "enabled: false", 1)} {
		was := mustParse(t, steerSystem+auth)
		for change, steers := range map[string]bool{
			"192.0.2.1]|192.0.2.9]":                 true,
			"gateway: 192.0.2.2|gateway: 192.0.2.9": true,
			"198.51.100.0/24|10.0.0.5/32":           true,
			"192.0.2.53|192.0.2.66":                 true,
			"example.net|evil.example":              true,
			"192.0.2.11/24|192.0.2.11/16":           true,
			"dns_search:|ports: [{label: Mgmt-02, addresses: [10.9.0.1/24]}]\n      dns_search:": true,
			"192.0.2.11/24|192.0.2.12/24": false,
			"hostname: gw1|hostname: gw9": false,
			"comment: x|comment: y":       false,
		} {
			old, new, _ := strings.Cut(change, "|")
			text := strings.Replace(steerSystem, old, new, 1)
			if text == steerSystem {
				t.Fatalf("%q changes nothing", change)
			}
			parts := mustParse(t, text+auth).SuperuserParts(was)
			want := steers && (name == "RADIUS" || name == "TACACS+")
			if got := len(parts) > 0; got != want {
				t.Errorf("%s, %q: %v", name, change, parts)
			}
		}
	}
}

// The same in the section of the other member of a cluster.
func TestSteeringOfTheOtherMember(t *testing.T) {
	text := "schema_version: 2\n" + strings.TrimPrefix(tacacsText, "\n") + "gateways:\n  - uuid: 11111111-1111-4111-8111-111111111111\n    name: gw1\n    management: {gateways: [192.0.2.1]}\n" +
		"  - uuid: 22222222-2222-4222-8222-222222222222\n    name: gw2\n    management: {gateways: [192.0.2.1]}\n"
	parse := func(text string) *Config {
		t.Helper()
		c, err := ParseFor([]byte(text), "11111111-1111-4111-8111-111111111111", "gw1")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	was := parse(text)
	i := strings.LastIndex(text, "192.0.2.1")
	if parts := parse(text[:i] + "192.0.2.9" + text[i+9:]).SuperuserParts(was); len(parts) != 1 {
		t.Errorf("%v", parts)
	}
	if parts := parse(text).SuperuserParts(was); len(parts) != 0 {
		t.Errorf("unchanged: %v", parts)
	}
}

// A shared secret that is typed has 16 characters at least; one that is
// stored goes on working, and the configuration with it is valid.
func TestShortTypedSecrets(t *testing.T) {
	short := mustParse(t, strings.Replace(tacacsText, "a-key-of-the-tacacs-server", "ten-chars!", 1))
	if ps := short.Validate(); len(ps) != 0 {
		t.Errorf("a stored configuration is refused: %v", ps)
	}
	if got := short.ShortTypedSecrets(); len(got) != 1 || !strings.Contains(got[0], "TACACS+") {
		t.Errorf("a short key that is typed: %v", got)
	}
	if got := short.Redact().ShortTypedSecrets(); len(got) != 0 {
		t.Errorf("the one that is stored: %v", got)
	}
	if got := mustParse(t, tacacsText).ShortTypedSecrets(); len(got) != 0 {
		t.Errorf("a long one: %v", got)
	}
}
