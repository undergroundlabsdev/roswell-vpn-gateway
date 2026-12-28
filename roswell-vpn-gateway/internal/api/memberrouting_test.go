// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"fmt"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
)

// In a cluster, a Virtual Router says what its routing has different on
// the other member, and the settings of the other member can be copied
// (D393).
func TestTheAPISaysWhatIsDifferentOnTheOtherMemberAndCopiesIt(t *testing.T) {
	const gw1, gw2 = "cf61d42d-5d44-4c47-9bd8-63845817669d", "6a3f3c69-7b58-4281-91e5-21804272c91e"
	text := `
schema_version: 2
interfaces:
  - {label: OUT-0001}
virtual_routers: [{name: VR-01}]
gateways:
  - uuid: ` + gw1 + `
    name: gw1
    interfaces: [{label: OUT-0001, addresses: [192.0.2.1/24]}]
    virtual_routers:
      - name: VR-01
        bgp: {asn: 65001, router_id: 10.255.0.1, neighbors: [{address: 192.0.2.9, remote_as: 65003, multihop: 2, password: gw1-secret}]}
  - uuid: ` + gw2 + `
    name: gw2
    interfaces: [{label: OUT-0001, addresses: [192.0.2.2/24]}]
    virtual_routers:
      - name: VR-01
        bgp: {asn: 65001, router_id: 10.255.0.2, max_paths: 2, redistribute: [connected], neighbors: [{address: 192.0.2.9, remote_as: 65003, multihop: 2, password: gw2-secret}]}
`
	e := setup(t)
	var loads []string
	members := []control.Member{{UUID: gw1, Name: "gw1", Own: true}, {UUID: gw2, Name: "gw2"}}
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		switch r.Op {
		case control.OpShow:
			return &control.Response{OK: true, Text: text, Gateway: gw1, GatewayName: "gw1", Members: members}, nil
		case control.OpOverview:
			return &control.Response{OK: true, Overview: &control.Overview{Hostname: "gw1", Members: members}}, nil
		case control.OpLoad:
			text = r.Text
			loads = append(loads, r.Text)
			return &control.Response{OK: true, Pending: true}, nil
		}
		return &control.Response{OK: true}, nil
	}
	e.create("alice", accounts.RoleAdmin)
	e.create("rhea", accounts.RoleReadOnly)
	tok, _ := e.loginFully("alice")
	others := func() string {
		_, out := e.call(webUID, "GET", "/api/v1/network", tok, nil)
		return fmt.Sprint(out["virtual_routers"].([]any)[0].(map[string]any)["other_members"])
	}
	if got, want := others(), "[map[bgp:[Maximum Paths (ECMP) the redistribution] name:gw2 ospf:[] static_routes:[] uuid:"+gw2+"]]"; got != want {
		t.Fatalf("the other member:\n got %s\nwant %s", got, want)
	}
	// What the page got, it sends back with a change: the list is not a
	// part of the Virtual Router and is not refused.
	_, out := e.call(webUID, "GET", "/api/v1/network", tok, nil)
	vr := out["virtual_routers"].([]any)[0].(map[string]any)
	if code, res := e.call(webUID, "PUT", "/api/v1/virtual-routers/VR-01", tok, vr); code != 200 || res["saved"] != true {
		t.Fatalf("a save of what the page got: %d %v", code, res)
	}
	// An account that cannot change the configuration cannot copy.
	ro, _ := e.loginFully("rhea")
	if code, _ := e.call(webUID, "POST", "/api/v1/virtual-routers/VR-01/copy-routing", ro, map[string]string{"what": "bgp", "from": gw2}); code != 403 {
		t.Errorf("a copy by a read-only account: %d", code)
	}
	// What cannot be copied is said, and nothing is saved.
	n := len(loads)
	for _, bad := range []map[string]string{{"what": "bgp", "from": "none"}, {"what": "ospf", "from": gw2}, {"what": "rip", "from": gw2}} {
		if code, res := e.call(webUID, "POST", "/api/v1/virtual-routers/VR-01/copy-routing", tok, bad); code != 200 || res["saved"] != false || len(res["problems"].([]any)) != 1 || len(loads) != n {
			t.Errorf("a copy of %v: %d %v", bad, code, res)
		}
	}
	// The copy: the settings of gw2, with gw1's own router ID and neighbor.
	if code, res := e.call(webUID, "POST", "/api/v1/virtual-routers/VR-01/copy-routing", tok, map[string]string{"what": "bgp", "from": gw2}); code != 200 || res["saved"] != true {
		t.Fatalf("the copy: %d %v", code, res)
	}
	last := loads[len(loads)-1]
	if strings.Count(last, "max_paths: 2") != 2 || strings.Count(last, "- connected") != 2 || !strings.Contains(last, "router_id: 10.255.0.1") || !strings.Contains(last, "gw1-secret") ||
		!strings.Contains(last, "gw2-secret") {
		t.Errorf("after the copy vgwd was given:\n%s", last)
	}
	if got := others(); !strings.Contains(got, "bgp:[] name:gw2") {
		t.Errorf("after the copy there is still a difference: %s", got)
	}
}
