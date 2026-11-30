// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

const mismatchFile = `
schema_version: 2
interfaces:
  - {label: OUT-0001}
  - {label: IN-0001, virtual_router: VR-01}
virtual_routers:
  - {name: VR-01}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01}
gateways:
  - uuid: old-1
    name: gw-old
    interfaces:
      - {label: OUT-0001, addresses: [192.0.2.11/24], gateways: [192.0.2.1]}
      - {label: IN-0001, addresses: [10.1.0.1/24]}
    tunnel_interfaces:
      - {id: 1, addresses: [169.254.1.1/30]}
    virtual_routers:
      - name: VR-01
        static_routes: [{destination: 10.9.0.0/16, next_hop: interface, interface: TUN-0001}]
        bgp: {asn: 65001, neighbors: [{address: 169.254.1.2, remote_as: 65003}]}
    management: {hostname: gw-old, addresses: [10.0.0.11/24]}
  - uuid: peer-2
    name: gw-two
    interfaces:
      - {label: OUT-0001, addresses: [192.0.2.12/24]}
`

func TestMismatchAndTakeOver(t *testing.T) {
	view := func(uuid string) *Config {
		t.Helper()
		c, err := ParseFor([]byte(mismatchFile), uuid, "gw-new")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// A gateway by itself with the configuration of two others: both are
	// strangers, and it owns nothing.
	if s, own := view("new-9").Strangers(); len(s) != 2 || own {
		t.Fatalf("by itself: %+v own=%v", s, own)
	}
	// In a cluster the other member is no stranger.
	s, own := view("new-9").Strangers("peer-2")
	if len(s) != 1 || own || s[0].UUID != "old-1" || s[0].Name != "gw-old" || s[0].Hostname != "gw-old" || len(s[0].Management) != 1 {
		t.Fatalf("in a cluster: %+v own=%v", s, own)
	}
	for _, want := range []string{"OUT-0001: 192.0.2.11/24", "IN-0001: 10.1.0.1/24"} {
		if !strings.Contains(strings.Join(s[0].Interfaces, "|"), want) {
			t.Errorf("interfaces lack %q: %q", want, s[0].Interfaces)
		}
	}
	if s[0].TunnelInterfaces[0] != "TUN-0001: 169.254.1.1/30" || s[0].VirtualRouters[0] != "VR-01: 1 static routes, BGP AS 65001 with 1 neighbors" {
		t.Errorf("what it owns: %+v", s[0])
	}
	// A new member that joined (only the other member has values) and a
	// gateway that owns its values: no mismatch.
	if s, _ := view("new-9").Strangers("old-1", "peer-2"); len(s) != 0 {
		t.Errorf("a new member has strangers: %+v", s)
	}
	if s, own := view("old-1").Strangers("peer-2"); len(s) != 0 || !own {
		t.Errorf("the owner: %+v own=%v", s, own)
	}
	// A stranger beside the gateway's own values is a warning's business.
	if s, own := view("peer-2").Strangers(); len(s) != 1 || !own {
		t.Errorf("a stranger beside its own: %+v own=%v", s, own)
	}
	// A configuration without sections has neither.
	flat, _ := Parse([]byte("schema_version: 1\nvirtual_routers:\n  - {name: VR-01}\n"))
	if s, own := flat.Strangers(); len(s) != 0 || own {
		t.Error("a configuration without sections has strangers")
	}

	// Taking over: what was gw-old's is this gateway's; the other member keeps its own.
	before := view("new-9")
	if len(before.Interfaces[0].Addresses) != 0 || before.VR("VR-01").BGP != nil {
		t.Fatal("a gateway without a section has values")
	}
	after, err := before.TakeOver("old-1")
	if err != nil {
		t.Fatal(err)
	}
	if after.Gateway() != "new-9" || len(after.Interfaces) != 2 || after.Interfaces[0].Addresses[0] != "192.0.2.11/24" || after.VR("VR-01").BGP == nil || after.VR("VR-01").BGP.ASN != 65001 ||
		len(after.TunnelInterfaces[0].Addresses) != 1 || after.System == nil || after.System.Hostname != "gw-old" {
		t.Errorf("after taking over: %+v", after)
	}
	text, err := after.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(text), "old-1") || !strings.Contains(string(text), "uuid: new-9") || !strings.Contains(string(text), "uuid: peer-2") || !strings.Contains(string(text), "192.0.2.12/24") {
		t.Errorf("the file after taking over:\n%s", text)
	}
	again, err := ParseFor(text, "new-9", "gw-new")
	if err != nil {
		t.Fatal(err)
	}
	if s, own := again.Strangers("peer-2"); len(s) != 0 || !own {
		t.Errorf("a mismatch is left: %+v own=%v", s, own)
	}
	// The view it was made from is not changed.
	if len(before.Interfaces[0].Addresses) != 0 {
		t.Error("taking over changed the configuration it began with")
	}
	// What is refused.
	for name, c := range map[string]struct{ me, from string }{
		"itself":            {"new-9", "new-9"},
		"a gateway unknown": {"new-9", "nobody"},
		"with its own":      {"peer-2", "old-1"},
	} {
		if _, err := view(c.me).TakeOver(c.from); err == nil {
			t.Errorf("%s: taken over", name)
		}
	}
	if _, err := flat.TakeOver("old-1"); err == nil {
		t.Error("a configuration without sections was taken over")
	}
}
