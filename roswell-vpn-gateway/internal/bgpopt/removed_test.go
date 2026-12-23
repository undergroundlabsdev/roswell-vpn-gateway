// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package bgpopt

import (
	"strings"
	"testing"
)

// A setting that was taken out is refused with its reason (D257), and is
// not written to the routing daemon.
func TestRemovedSettingSaysWhy(t *testing.T) {
	_, bad := Clean(ScopeInstanceAF, map[string]any{"import_vrf": "VR-02"})
	if len(bad) != 1 || !strings.Contains(bad[0], "was a setting before, but it was removed") || !strings.Contains(bad[0], "kept separate") {
		t.Errorf("%v", bad)
	}
	for _, o := range Options(ScopeInstanceAF) {
		if strings.Contains(o.FRR, "import vrf") || o.Ref == RefVR {
			t.Errorf("%s still reaches into another Virtual Router", o.Key)
		}
	}
}
