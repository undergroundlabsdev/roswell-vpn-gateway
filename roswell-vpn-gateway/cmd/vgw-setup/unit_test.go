// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"os"
	"regexp"
	"testing"
)

// The wizard brings the management port up with ifup, which starts the DHCP
// client in the wizard's own service. When the wizard ends, systemd must end
// the wizard alone: with the DHCP client gone nobody renews the lease, and
// the gateway loses its address when it runs out (D360).
func TestTheWizardsUnitLeavesTheDHCPClientRunning(t *testing.T) {
	b, err := os.ReadFile("../../packaging/roswell-setup@.service")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?ms)^\[Service\]$.*^KillMode=process$`).Match(b) {
		t.Error("roswell-setup@.service does not set KillMode=process: the DHCP client ends with the wizard")
	}
}
