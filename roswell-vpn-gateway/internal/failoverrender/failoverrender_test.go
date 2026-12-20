// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package failoverrender

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRender(t *testing.T) {
	text, on := Render(Input{VRID: 51,
		Instances: []Instance{{Name: "OUT-0002", Device: "enX3", Source: netip.MustParseAddr("198.18.5.11"), Peer: netip.MustParseAddr("198.18.5.12"),
			Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.5.20/24")}}},
		More:  []Address{{netip.MustParsePrefix("3105::20/64"), "enX3"}, {netip.MustParsePrefix("10.201.22.1/24"), "enX2"}},
		Track: []string{"enX2"}})
	if !on {
		t.Fatal("nothing to run")
	}
	for _, want := range []string{"vrrp_version 3\n", "vrrp_instance OUT_0002 {\n", "    state BACKUP\n    nopreempt\n    priority 100\n    interface enX3\n    virtual_router_id 51\n",
		"    unicast_ttl 255\n    unicast_src_ip 198.18.5.11\n    unicast_peer {\n        198.18.5.12 min_ttl 255\n    }\n",
		"    virtual_ipaddress {\n        198.18.5.20/24 dev enX3\n    }\n",
		"    virtual_ipaddress_excluded {\n        3105::20/64 dev enX3\n        10.201.22.1/24 dev enX2\n    }\n",
		"    track_interface {\n        enX2\n    }\n", "vrrp_sync_group ROSWELL {\n    group {\n        OUT_0002\n    }\n}\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %q in:\n%s", want, text)
		}
	}
	// The preferred member (D265) has the higher priority and takes the addresses back.
	pref, _ := Render(Input{VRID: 51, Preferred: true, Instances: []Instance{{Name: "OUT-0002", Device: "enX3", Source: netip.MustParseAddr("198.18.5.11"), Peer: netip.MustParseAddr("198.18.5.12"),
		Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.5.20/24")}}}})
	if !strings.Contains(pref, "    state BACKUP\n    priority 150\n    preempt_delay 60\n    interface enX3\n") || strings.Contains(pref, "nopreempt") {
		t.Errorf("the preferred member:\n%s", pref)
	}
	if _, on := Render(Input{VRID: 51}); on {
		t.Error("runs without an instance")
	}
}
