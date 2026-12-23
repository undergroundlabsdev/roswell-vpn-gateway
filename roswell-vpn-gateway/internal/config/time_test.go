// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

// The time servers of a gateway (D372) are in its section, like its name
// servers: none set means the ntp.org pool, a list means those servers in
// place of it, and no_time_servers means none at all. Each value stays as
// it was written through a parse and a marshal: a default does not become
// an explicit value, nor the reverse.
func TestTimeServersInTheGatewaysSection(t *testing.T) {
	const gw1, gw2 = "cf61d42d-5d44-4c47-9bd8-63845817669d", "6a3f3c69-7b58-4281-91e5-21804272c91e"
	const file = `
schema_version: 2
virtual_routers: [{name: VR-01}]
gateways:
  - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d
    name: gw1
    management:
      time_servers: [ntp1.example.com, 192.0.2.123, "2001:db8::123"]
  - uuid: 6a3f3c69-7b58-4281-91e5-21804272c91e
    name: gw2
    management: {no_time_servers: true}
`
	one, err := ParseFor([]byte(file), gw1, "gw1")
	if err != nil {
		t.Fatal(err)
	}
	if one.System == nil || strings.Join(one.System.TimeServers, ",") != "ntp1.example.com,192.0.2.123,2001:db8::123" || one.System.NoTimeServers {
		t.Fatalf("gw1's view: %+v", one.System)
	}
	if one.System.Empty() {
		t.Error("a section with time servers alone counts as empty")
	}
	if ps := one.Validate(); len(ps) != 0 {
		t.Fatalf("good time servers are refused: %v", ps)
	}
	two, _ := ParseFor([]byte(file), gw2, "gw2")
	if two.System == nil || !two.System.NoTimeServers || len(two.System.TimeServers) != 0 || two.System.Empty() {
		t.Fatalf("gw2's view: %+v", two.System)
	}
	if ps := two.Validate(); len(ps) != 0 {
		t.Fatalf("no time servers is refused: %v", ps)
	}

	// Each keeps its own through a change of the other's, and the file
	// says the same after a round trip.
	one.System.TimeServers = []string{"ntp2.example.com"}
	out, err := one.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	again, _ := ParseFor(out, gw1, "gw1")
	two, _ = ParseFor(out, gw2, "gw2")
	if strings.Join(again.System.TimeServers, ",") != "ntp2.example.com" || !two.System.NoTimeServers {
		t.Fatalf("after gw1's change:\n%s", out)
	}
	if !strings.Contains(string(out), "no_time_servers: true") {
		t.Fatalf("gw2's choice is lost:\n%s", out)
	}

	// The default is written as nothing.
	again.System.TimeServers = nil
	out, _ = again.Marshal()
	back, _ := ParseFor(out, gw1, "gw1")
	if strings.Contains(string(out), "ntp2.example.com") || back.System != nil {
		t.Fatalf("the default is not written as nothing:\n%s", out)
	}
	if strings.Count(string(out), "time_servers") != 1 {
		t.Fatalf("a default became a value:\n%s", out)
	}

	// What is refused.
	for change, want := range map[string]string{
		`time_servers: [ntp1.example.com, 192.0.2.123, "2001:db8::123"]|time_servers: [a.example, b.example, c.example, d.example]`: "maximum of three time servers",
		`time_servers: [ntp1.example.com, 192.0.2.123, "2001:db8::123"]|time_servers: [ntp]`:                                        "time server \"ntp\"",
		`time_servers: [ntp1.example.com, 192.0.2.123, "2001:db8::123"]|time_servers: ["not a name"]`:                               "time server \"not a name\"",
		`time_servers: [ntp1.example.com, 192.0.2.123, "2001:db8::123"]|time_servers: [0.0.0.0]`:                                    "time server \"0.0.0.0\"",
		`time_servers: [ntp1.example.com, 192.0.2.123, "2001:db8::123"]|time_servers: [224.0.1.1]`:                                  "time server \"224.0.1.1\"",
		`time_servers: [ntp1.example.com, 192.0.2.123, "2001:db8::123"]|time_servers: ["fe80::1%eth0"]`:                             "time server \"fe80::1%eth0\"",
		`time_servers: [ntp1.example.com, 192.0.2.123, "2001:db8::123"]|time_servers: [NTP1.example.com]`:                           "time server \"NTP1.example.com\"",
		`time_servers: [ntp1.example.com, 192.0.2.123, "2001:db8::123"]|time_servers: [a.example, a.example]`:                       "two times",
		"time_servers: [ntp1.example.com, 192.0.2.123, \"2001:db8::123\"]|time_servers: [a.example]\n      no_time_servers: true":   "no_time_servers",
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
