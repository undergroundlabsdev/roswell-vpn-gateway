// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package lldprender

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

func TestRender(t *testing.T) {
	c, err := config.Parse([]byte(`
schema_version: 1
virtual_routers:
  - {name: VR-01}
interfaces:
  - {label: OUT-0001}
  - {label: IN-0001, virtual_router: VR-01}
lldp:
  enabled: true
  transmit: [Mgmt, IN-0001]
`))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
	text, on := Render(c, []Port{{"enX2", "IN-0001"}, {"enX0", "Mgmt"}, {"enX1", "OUT-0001"}})
	if !on {
		t.Fatal("LLDP that is enabled does not run")
	}
	for _, want := range []string{`configure system description "Roswell VPN Gateway"` + "\n", "configure system ip management pattern !*\n", "unconfigure lldp management-addresses-advertisements\n",
		"configure system interface pattern enX0,enX1,enX2\n",
		// it listens everywhere and sends only where it is told to
		"configure ports enX0 lldp status rx-and-tx\n", "configure ports enX1 lldp status rx-only\n", "configure ports enX2 lldp status rx-and-tx\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %q in:\n%s", want, text)
		}
	}
	if _, on := Render(c, nil); on {
		t.Error("LLDP runs without an interface")
	}
	c.LLDP.Enabled = false
	if _, on := Render(c, []Port{{"enX0", "Mgmt"}}); on {
		t.Error("LLDP that is disabled runs")
	}
	// What is named must be an interface: no VLAN, no stranger.
	for bad, want := range map[string]string{"[Mgmt, Mgmt]": "Mgmt is given two times", "[TUN-0001]": "is not a management interface or an Ethernet interface", "[IN-0009]": "is not a management interface or an Ethernet interface"} {
		c, err := config.Parse([]byte("schema_version: 1\nlldp: {transmit: " + bad + "}\n"))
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
