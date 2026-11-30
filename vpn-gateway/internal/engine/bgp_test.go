// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
)

func TestBGPNeighbors(t *testing.T) {
	c, err := config.Parse([]byte(`
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      neighbors:
        - {address: 169.254.1.2, remote_as: 65003, bfd: true, description: site B, address_families: [ipv4, ipv6]}
        - {address: 169.254.1.6, remote_as: 65004}
        - {address: 169.254.1.10, remote_as: 65005}
        - {address: 169.254.1.14, remote_as: 65006, enabled: false}
  - name: VR-02
`))
	if err != nil {
		t.Fatal(err)
	}
	f := platform.NewFake()
	f.BGPJSON = `{"VR-01":{
	 "ipv4Unicast":{"peers":{"169.254.1.2":{"state":"Established","peerUptime":"00:12:01","pfxRcd":3,"pfxSnt":2},
	                         "169.254.1.6":{"state":"Active","peerUptime":"never","pfxRcd":0,"pfxSnt":0}}},
	 "ipv6Unicast":{"peers":{"169.254.1.2":{"state":"Established","peerUptime":"00:12:01","pfxRcd":1,"pfxSnt":1}}}},
	 "VR-09":{"ipv4Unicast":{"peers":{"169.254.1.10":{"state":"Established"}}}}}`
	e := &Engine{P: f}
	got := e.Neighbors(context.Background(), c)
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	a := got[0]
	if a.State != "up" || a.Received != 4 || a.Sent != 3 || a.Since != "00:12:01" || !a.BFD || a.VirtualRouter != "VR-01" || a.Description != "site B" {
		t.Errorf("established: %+v", a)
	}
	if got[1].State != "connecting" || got[1].Since != "" || got[1].Detail != "Active" {
		t.Errorf("active: %+v", got[1])
	}
	// A neighbor the routing daemon does not report, even one that is up
	// in another routing instance, is down.
	if got[2].State != "down" {
		t.Errorf("unknown to the daemon: %+v", got[2])
	}
	if got[3].State != "disabled" {
		t.Errorf("disabled: %+v", got[3])
	}
	// Without BGP the routing daemon is not asked at all, and bad JSON is not a crash.
	f.BGPJSON = "not json"
	if n := e.Neighbors(context.Background(), c); len(n) != 4 || n[0].State != "down" {
		t.Errorf("%+v", n)
	}
}
