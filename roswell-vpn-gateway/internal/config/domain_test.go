// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

// The domain name of a gateway (D376) is in its section, like its host
// name: no key leaves the domain as the system has it, domain sets it, and
// no_domain removes it. Each state keeps its form through a parse and a
// marshal.
func TestDomainInTheGatewaysSection(t *testing.T) {
	const gw1, gw2 = "cf61d42d-5d44-4c47-9bd8-63845817669d", "6a3f3c69-7b58-4281-91e5-21804272c91e"
	const file = `
schema_version: 2
virtual_routers: [{name: VR-01}]
gateways:
  - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d
    name: gw1
    management:
      hostname: vpn1
      domain: example.com
  - uuid: 6a3f3c69-7b58-4281-91e5-21804272c91e
    name: gw2
    management: {no_domain: true}
`
	one, err := ParseFor([]byte(file), gw1, "gw1")
	if err != nil {
		t.Fatal(err)
	}
	if one.System == nil || one.System.Domain != "example.com" || one.System.NoDomain {
		t.Fatalf("gw1's view: %+v", one.System)
	}
	if ps := one.Validate(); len(ps) != 0 {
		t.Fatalf("a good domain is refused: %v", ps)
	}
	two, _ := ParseFor([]byte(file), gw2, "gw2")
	if two.System == nil || !two.System.NoDomain || two.System.Domain != "" || two.System.Empty() {
		t.Fatalf("gw2's view: %+v", two.System)
	}
	if ps := two.Validate(); len(ps) != 0 {
		t.Fatalf("no domain is refused: %v", ps)
	}
	if (&System{Domain: "example.com"}).Empty() {
		t.Error("a section with a domain alone counts as empty")
	}
	// A domain is not where the logins go (D361): it is not a part of the
	// settings that steer.
	if (&System{Domain: "example.com"}).Steering() != "" {
		t.Error("the domain counts as a setting that steers")
	}

	// Each keeps its own through a change of the other's.
	one.System.Domain = "example.net"
	out, err := one.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	again, _ := ParseFor(out, gw1, "gw1")
	two, _ = ParseFor(out, gw2, "gw2")
	if again.System.Domain != "example.net" || !two.System.NoDomain || !strings.Contains(string(out), "no_domain: true") {
		t.Fatalf("after gw1's change:\n%s", out)
	}
	// No key is written as nothing.
	again.System.Domain = ""
	out, _ = again.Marshal()
	if strings.Contains(string(out), "example.net") || strings.Count(string(out), "domain") != 1 {
		t.Fatalf("a default became a value:\n%s", out)
	}

	// A domain of one part is what the setup wizard takes.
	for _, ok := range []string{"lan", "lab.test", "a-b.example.co.uk"} {
		c, _ := ParseFor([]byte(strings.Replace(file, "domain: example.com", "domain: "+ok, 1)), gw1, "gw1")
		if ps := c.Validate(); len(ps) != 0 {
			t.Errorf("%s is refused: %v", ok, ps)
		}
	}

	// What is refused.
	// 251 characters: a domain, but too long for a full name with vpn1.
	long := strings.Repeat("a", 62) + "." + strings.Repeat("b", 62) + "." + strings.Repeat("c", 62) + "." + strings.Repeat("d", 62)
	for change, want := range map[string]string{
		"domain: example.com|domain: Example.com":                        `domain name "Example.com"`,
		"domain: example.com|domain: bad_name.example":                   `domain name "bad_name.example"`,
		"domain: example.com|domain: -a.example":                         `domain name "-a.example"`,
		"domain: example.com|domain: a..example":                         `domain name "a..example"`,
		"domain: example.com|domain: example.com.":                       `domain name "example.com."`,
		"domain: example.com|domain: \"ex ample.com\"":                   `domain name "ex ample.com"`,
		"domain: example.com|domain: \"example.com\\nhost\"":             `domain name "example.com\nhost"`,
		"domain: example.com|domain: " + long:                            "the full name vpn1." + long[:10],
		"domain: example.com|domain: example.com\n      no_domain: true": "domain and no_domain cannot be set together",
	} {
		parts := strings.SplitN(change, "|", 2)
		c, err := ParseFor([]byte(strings.Replace(file, parts[0], parts[1], 1)), gw1, "gw1")
		if err != nil {
			t.Errorf("%s: %v", parts[1], err)
			continue
		}
		found := false
		for _, p := range c.Validate() {
			found = found || strings.Contains(p.Text, want)
		}
		if !found {
			t.Errorf("%s: no problem with %q: %v", parts[1], want, c.Validate())
		}
	}
}
