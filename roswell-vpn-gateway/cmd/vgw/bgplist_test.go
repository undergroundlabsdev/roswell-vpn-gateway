// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/control"
)

// "vgw show bgp" gives the state of the BGP session as the protocol names
// it, beside the gateway's word, as "vgw show ospf" does (D390): "down"
// alone did not say if the neighbor was idle or shut down for too many
// prefixes.
func TestShowBGPHasTheStateOfTheSession(t *testing.T) {
	text := bgpListText([]control.Neighbor{
		{VirtualRouter: "VR-01", Address: "192.0.2.202", RemoteAS: 64501, State: "up", Detail: "Established", Since: "2d03h10m", Received: 3, Sent: 2},
		{VirtualRouter: "VR-01", Address: "192.0.2.206", RemoteAS: 64502, State: "down", Detail: "Idle (PfxCt)", Since: "00:12:40"},
		{VirtualRouter: "VR-02", Address: "fd00:ffff:1::2", RemoteAS: 4200000001, State: "connecting", Detail: "Active", Since: "00:00:09"},
	})
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("%d lines:\n%s", len(lines), text)
	}
	if got := strings.Fields(lines[0]); strings.Join(got, " ") != "INSTANCE NEIGHBOR REMOTE AS STATE DETAIL FOR PFXRCD PFXSNT" {
		t.Errorf("the heading: %q", lines[0])
	}
	// Each value starts below its heading.
	for _, col := range []string{"NEIGHBOR", "STATE", "DETAIL", "FOR"} {
		at := strings.Index(lines[0], col)
		for i, want := range map[string][]string{"NEIGHBOR": {"192.0.2.202", "192.0.2.206", "fd00:ffff:1::2"}, "STATE": {"up", "down", "connecting"},
			"DETAIL": {"Established", "Idle (PfxCt)", "Active"}, "FOR": {"2d03h10m", "00:12:40", "00:00:09"}}[col] {
			if !strings.HasPrefix(lines[i+1][at:], want) {
				t.Errorf("line %d, column %s: %q", i+1, col, lines[i+1])
			}
		}
	}
	if !strings.HasSuffix(lines[1], "     3      2") {
		t.Errorf("the numbers of prefixes: %q", lines[1])
	}
}
