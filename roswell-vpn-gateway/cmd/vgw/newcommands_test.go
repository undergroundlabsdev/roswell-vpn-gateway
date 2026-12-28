// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/control"
)

// Commands for what only the web interface could do (D392): the role of an
// account, the LLDP neighbors, the configuration mismatch with Take Over,
// and the three actions on a BGP session.
func TestCommandsForWhatOnlyTheWebInterfaceCouldDo(t *testing.T) {
	for _, want := range []string{"  vgw admin role <name> <role> ", "  vgw show lldp ", "  vgw mismatch ",
		"  vgw mismatch take-over <uuid> [--yes]", "  vgw bgp refresh|resend <VR-nn> <neighbor>", "  vgw bgp reset <VR-nn> <neighbor> [--yes]"} {
		if !strings.Contains(usage, want) {
			t.Errorf("the help lacks %q", want)
		}
	}
	for cmd, want := range map[string]string{"admin role alice operator": lineNow, "mismatch take-over 6a3f3c69": lineNow, "bgp reset VR-01 192.0.2.2": lineNow,
		"bgp refresh VR-01 192.0.2.2": lineNow, "mismatch": "", "show lldp": ""} {
		if got := effectLine(strings.Fields(cmd)); got != want {
			t.Errorf("vgw %s ends with %q, want %q", cmd, got, want)
		}
	}
	for cmd, asks := range map[string]bool{"mismatch take-over 6a3f3c69": true, "bgp reset VR-01 192.0.2.2": true, "bgp refresh VR-01 192.0.2.2": false, "admin role alice operator": false, "mismatch": false} {
		if asksFirst(strings.Fields(cmd)) != asks {
			t.Errorf("vgw %s: asks first is not %v", cmd, asks)
		}
	}
	lldp := lldpText([]control.LLDPNeighbor{{Device: "enp2s0", Label: "OUT-0001", Name: "core-sw1", PortID: "Gi1/0/12", Management: []string{"172.30.10.2"}, VLAN: "3104"},
		{Device: "enp3s0", Name: "access-2", PortID: "Eth7"}})
	lines := strings.Split(strings.TrimRight(lldp, "\n"), "\n")
	if len(lines) != 3 || strings.Join(strings.Fields(lines[0]), " ") != "DEVICE LABEL NEIGHBOR PORT VLAN MANAGEMENT" ||
		strings.Join(strings.Fields(lines[1]), " ") != "enp2s0 OUT-0001 core-sw1 Gi1/0/12 3104 172.30.10.2" || strings.Join(strings.Fields(lines[2]), " ") != "enp3s0 - access-2 Eth7 - -" {
		t.Errorf("the LLDP neighbors:\n%s", lldp)
	}
	if got := lldpText(nil); got != "No LLDP neighbor is heard. LLDP must be enabled (Management, LLDP), and the neighbor must send it.\n" {
		t.Errorf("no neighbor: %q", got)
	}
	none := mismatchText(&control.Mismatch{UUID: "cf61d42d", Hostname: "gw1"})
	if none != "There is no configuration mismatch: the configuration belongs to this gateway.\n" {
		t.Errorf("no mismatch: %q", none)
	}
	text := mismatchText(&control.Mismatch{Mismatch: true, UUID: "cf61d42d", Hostname: "gw1", Gateways: []control.MismatchGateway{{UUID: "6a3f3c69", Name: "old-gw", Hostname: "old-gw",
		Management: []string{"192.0.2.11/24"}, Interfaces: []string{"OUT-0001: 198.51.100.1/24"}, VPNConnections: []string{"site-b from 198.51.100.1 (OUT-0001)"}}}})
	for _, want := range []string{"Configuration mismatch: the configuration belongs to another gateway", "old-gw (6a3f3c69)", "192.0.2.11/24", "OUT-0001: 198.51.100.1/24", "site-b from 198.51.100.1",
		"vgw mismatch take-over 6a3f3c69"} {
		if !strings.Contains(text, want) {
			t.Errorf("the mismatch lacks %q:\n%s", want, text)
		}
	}
}
