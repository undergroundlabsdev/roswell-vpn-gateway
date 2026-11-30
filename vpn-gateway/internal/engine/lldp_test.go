// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"os"
	"testing"
)

// The report is one taken from the LLDP daemon itself (lldpd 1.0.18).
func TestParseLLDP(t *testing.T) {
	b, err := os.ReadFile("testdata/lldp-neighbors.json")
	if err != nil {
		t.Fatal(err)
	}
	got := parseLLDP(string(b))
	if len(got) != 1 {
		t.Fatalf("%d neighbors", len(got))
	}
	n := got[0]
	if n.Device != "lt0" || n.Name != "core-sw-1" || n.Description != "Test switch, software 1.2" || n.ChassisID != "f6:b5:ea:6c:0c:1f" || n.PortDescr != "lt1" || n.Age != "00:00:07" {
		t.Errorf("%+v", n)
	}
	// The link-local address is left out; only what is switched on is named.
	if len(n.Management) != 1 || n.Management[0] != "192.0.2.77" {
		t.Errorf("management %v", n.Management)
	}
	if len(n.Capabilities) != 1 || n.Capabilities[0] != "Router" {
		t.Errorf("capabilities %v", n.Capabilities)
	}
	if parseLLDP("{\"lldp\": [{}]}") != nil || parseLLDP("nonsense") != nil {
		t.Error("a report without neighbors gives some")
	}
}
