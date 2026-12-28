// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"fmt"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
)

// The MTU of a Tunnel Interface can be set through the API (D389): sent, it
// replaces; not sent, as by the form of a VPN Connection, what is set stays.
func TestTunnelInterfaceMTU(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	put := func(body map[string]any) (map[string]any, string) {
		t.Helper()
		body["virtual_router"], body["addresses"] = "VR-01", []string{"169.254.7.1/30"}
		code, out := e.call(webUID, "PUT", "/api/v1/tunnel-interfaces/7", tok, body)
		if code != 200 {
			t.Fatalf("%d %v", code, out)
		}
		return out, (*asked)[len(*asked)-1].Text
	}
	if out, sent := put(map[string]any{"mtu": 1380}); out["saved"] != true || !strings.Contains(sent, "mtu: 1380") {
		t.Fatalf("the MTU is not in the configuration: %v\n%s", out, sent)
	}
	// The page reads it back.
	_, out := e.call(webUID, "GET", "/api/v1/vpn", tok, nil)
	found := false
	for _, x := range out["tunnel_interfaces"].([]any) {
		if tun := x.(map[string]any); tun["label"] == "TUN-0007" {
			found = fmt.Sprint(tun["mtu"]) == "1380"
		}
	}
	if !found {
		t.Errorf("the list of Tunnel Interfaces does not give the MTU: %v", out["tunnel_interfaces"])
	}
	if _, sent := put(map[string]any{"comment": "no MTU sent"}); !strings.Contains(sent, "mtu: 1380") {
		t.Errorf("a save that does not send the MTU removed it:\n%s", sent)
	}
	if _, sent := put(map[string]any{"mtu": 0}); strings.Contains(sent, "mtu: 1380") {
		t.Errorf("an MTU of 0 did not remove it:\n%s", sent)
	}
	// The range, 1280 to 9216, is the configuration check's (vgwd answers
	// with the problems of a load); package config tests it.
}
