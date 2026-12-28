// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

// The time zone of a gateway (D389) is in its section, like its time
// servers: before, only the setup wizard could set it. None set: the zone
// stays as the system has it. Each member has its own.
func TestTimeZoneInTheGatewaysSection(t *testing.T) {
	const gw1, gw2 = "cf61d42d-5d44-4c47-9bd8-63845817669d", "6a3f3c69-7b58-4281-91e5-21804272c91e"
	const file = `
schema_version: 2
virtual_routers: [{name: VR-01}]
gateways:
  - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d
    name: gw1
    management: {time_zone: Europe/Berlin}
  - uuid: 6a3f3c69-7b58-4281-91e5-21804272c91e
    name: gw2
`
	one, err := ParseFor([]byte(file), gw1, "gw1")
	if err != nil {
		t.Fatal(err)
	}
	if one.System == nil || one.System.TimeZone != "Europe/Berlin" {
		t.Fatalf("gw1's view: %+v", one.System)
	}
	if one.System.Empty() {
		t.Error("a section with a time zone alone counts as empty")
	}
	if ps := one.Validate(); len(ps) != 0 {
		t.Fatalf("a good time zone is refused: %v", ps)
	}
	two, _ := ParseFor([]byte(file), gw2, "gw2")
	if two.System != nil && two.System.TimeZone != "" {
		t.Fatalf("gw2 has gw1's time zone: %+v", two.System)
	}
	out, err := one.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(out), "time_zone: Europe/Berlin") != 1 {
		t.Errorf("after a round trip:\n%s", out)
	}
	for _, zone := range []string{"UTC", "America/New_York", "Asia/Kolkata", "Etc/GMT+5"} {
		if !ValidTimeZone(zone) {
			t.Errorf("%s is refused", zone)
		}
	}
	for _, zone := range []string{"Berlin", "Europe/Atlantis", "Local", "../etc/passwd", "/usr/share/zoneinfo/UTC", "Europe/Berlin\n", " UTC", "europe/berlin "} {
		if ValidTimeZone(zone) {
			t.Errorf("%q is accepted", zone)
		}
		one.System.TimeZone = zone
		if ps := one.Validate(); len(ps) != 1 || !strings.Contains(ps[0].Text, "time zone") || !strings.Contains(ps[0].Text, "Europe/London") {
			t.Errorf("%q: %v", zone, ps)
		}
	}
}

// The MTU of a Tunnel Interface has the range of an Ethernet interface's.
func TestTunnelInterfaceMTURange(t *testing.T) {
	text := `
virtual_routers: [{name: VR-01}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, mtu: MTU}
`
	for mtu, bad := range map[string]bool{"1280": false, "1380": false, "9216": false, "1279": true, "100": true, "9217": true} {
		ps := parse(t, strings.Replace(text, "MTU", mtu, 1)).Validate()
		if bad != (len(ps) == 1 && strings.Contains(ps[0].Text, "1280 to 9216")) || !bad && len(ps) != 0 {
			t.Errorf("MTU %s: %v", mtu, ps)
		}
	}
}
