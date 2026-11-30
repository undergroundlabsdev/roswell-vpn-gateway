// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
)

// The two reports as FRR 10.3 gave them in the lab.
const (
	ospfV2 = `{"VR-01":{"vrfName":"VR-01","vrfId":7,"neighbors":{"10.203.10.1":[{"nbrState":"Full/-","nbrPriority":1,"converged":"Full","role":"DROther",
	  "upTimeInMsec":57849,"upTime":"57.849s","deadTime":"32.156s","ifaceAddress":"169.254.1.2","ifaceName":"TUN-0001:169.254.1.1"}]}}}`
	ospfV3 = `{"neighbors":[{"neighborId":"10.203.10.1","priority":1,"deadTime":"00:00:32","state":"ExChange","ifState":"PointToPoint",
	  "duration":"00:00:55","interfaceName":"TUN-0001","interfaceState":"PointToPoint"}]}`
)

func TestOSPFNeighbors(t *testing.T) {
	c, err := config.Parse([]byte(`
interfaces:
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
virtual_routers:
  - name: VR-01
    ospf:
      interfaces:
        - {interface: TUN-0001, area: "0", address_families: [ipv4, ipv6]}
        - {interface: TUN-0002, area: "0"}
        - {interface: IN-0001, area: "0", passive: true}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01, addresses: [169.254.2.1/30]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatal(ps)
	}
	f := platform.NewFake()
	f.OSPFJSON = [2]string{ospfV2, ospfV3}
	e := &Engine{P: f}
	got := e.OSPF(context.Background(), c, &localstate.State{Labels: map[string]localstate.Assignment{}})
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	if a := got[0]; a.Interface != "TUN-0001" || a.Family != "IPv4" || a.Neighbor != "10.203.10.1" || a.State != "up" || a.Detail != "Full" || a.Since != "57.849s" {
		t.Errorf("OSPFv2: %+v", a)
	}
	if a := got[1]; a.Family != "IPv6" || a.Neighbor != "10.203.10.1" || a.State != "connecting" || a.Detail != "ExChange" || a.Since != "00:00:55" {
		t.Errorf("OSPFv3: %+v", a)
	}
	// An interface without a neighbor is listed as down; a passive one not at all.
	if a := got[2]; a.Interface != "TUN-0002" || a.State != "down" || a.Neighbor != "" {
		t.Errorf("no neighbor: %+v", a)
	}
	f.OSPFJSON = [2]string{"", "not json"}
	if n := e.OSPF(context.Background(), c, &localstate.State{Labels: map[string]localstate.Assignment{}}); len(n) != 3 || n[0].State != "down" {
		t.Errorf("%+v", n)
	}
}
