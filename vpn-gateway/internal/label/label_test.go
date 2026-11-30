// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package label

import "testing"

func TestLabels(t *testing.T) {
	for in, want := range map[string]string{
		"OUT-01": "OUT-0001", "IN-04": "IN-0004", "TUN-12": "TUN-0012", "LO-01": "LO-0001", "IN-2011": "IN-2011", "TUN-123": "TUN-0123",
		"OUT-0001": "OUT-0001", "TUN-99999": "TUN-99999", "OUT-1": "OUT-1", "IN-007": "IN-007", "VR-01": "VR-01", "Mgmt-02": "Mgmt-02", "10.0.0.1": "10.0.0.1", "": "",
	} {
		if got := Canon(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
	for s, want := range map[string]int{"OUT-0001": 1, "OUT-0998": 998, "IN-9999": 9999, "TUN-0012": 12} {
		if n, ok := Parse(s[:len(s)-5], s); !ok || n != want {
			t.Errorf("%s: %d %v", s, n, ok)
		}
	}
	for _, bad := range []string{"OUT-01", "OUT-0999", "OUT-0000", "IN-00001", "TUN-12", "IN-04.2011", "out-0001"} {
		kind := bad[:len(bad)-len(bad[len("OUT"):])]
		for _, k := range []string{"OUT", "IN", "TUN", "LO", kind} {
			if _, ok := Parse(k, bad); ok {
				t.Errorf("%s accepted as %s", bad, k)
			}
		}
	}
	if Format("TUN", 7) != "TUN-0007" {
		t.Error(Format("TUN", 7))
	}
}
