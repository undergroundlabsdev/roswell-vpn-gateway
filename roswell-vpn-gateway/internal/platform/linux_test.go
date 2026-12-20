// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"strings"
	"testing"
)

func TestDeviceNamesRoundTrip(t *testing.T) {
	for _, in := range []Instance{{Kind: Hold}, {Kind: Outside, Number: 1}, {Kind: Outside, Number: 99},
		{Kind: VPN, Number: 1}, {Kind: VPN, Number: 2000}, {Kind: VPN, Number: MaxVPN}} {
		name, table := deviceOf(in)
		if len(name) > 15 {
			t.Errorf("%s is longer than a Linux device name may be", name)
		}
		got, ok := instanceOf(name, table)
		if !ok || got != in {
			t.Errorf("%s/%d -> %+v %v, want %+v", name, table, got, ok, in)
		}
	}
	if n, tb := deviceOf(Instance{Kind: Outside, Number: 1}); n != "VR-OUT-0001" || tb != 1001 {
		t.Errorf("first outside instance is %s table %d", n, tb)
	}
	if n, tb := deviceOf(Instance{Kind: VPN, Number: 1}); n != "VR-01" || tb != 10001 {
		t.Errorf("first Virtual Router is %s table %d", n, tb)
	}
	if n, tb := deviceOf(Instance{Kind: Hold}); n != "VR-HOLD" || tb != 1999 {
		t.Errorf("hold instance is %s table %d", n, tb)
	}
	// Devices that only look like the product's are not taken for them.
	for _, c := range []struct {
		name  string
		table uint32
	}{{"VR-OUT-0001", 5}, {"VR-01", 1001}, {"VR-OUT-1", 1001}, {"VR-1", 10001}, {"VR-OUT-0000", 1000}, {"VR-x", 1}, {"vrf-blue", 10}, {"VR-", 10000}} {
		if in, ok := instanceOf(c.name, c.table); ok {
			t.Errorf("%s/%d taken for %+v", c.name, c.table, in)
		}
	}
}

func TestUnitStartsOnlyVgwd(t *testing.T) {
	u := string(unitText("/usr/sbin/vgwd"))
	// It says when it answers, and a start that hangs is ended (D332).
	for _, want := range []string{"ExecStart=/usr/sbin/vgwd\n", "LimitCORE=0", "WantedBy=multi-user.target", "\nType=notify\n", "\nTimeoutStartSec=300\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q", want)
		}
	}
	if strings.Count(u, "ExecStart") != 1 {
		t.Error("the unit starts more than one program")
	}
	if _, err := NewLinux().StartAtBoot(t.Context(), "vgwd"); err == nil {
		t.Error("a relative program path was accepted")
	}
}
