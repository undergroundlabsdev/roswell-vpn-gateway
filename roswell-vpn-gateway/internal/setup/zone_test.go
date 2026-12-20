// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package setup

import (
	"net/netip"
	"testing"
)

// What the wizard takes, the configuration must take too (D359).
func TestAddressesWithAZone(t *testing.T) {
	if _, err := Gateway6("fe80::1%enX0", netip.Prefix{}); err == nil {
		t.Error("a gateway with a zone was accepted")
	}
	if _, err := Server("fe80::1%en X0"); err == nil {
		t.Error("a name server with a zone that is no interface name was accepted")
	}
	if _, err := Server("fe80::1%enX0"); err != nil {
		t.Errorf("a name server on the link: %v", err)
	}
}
