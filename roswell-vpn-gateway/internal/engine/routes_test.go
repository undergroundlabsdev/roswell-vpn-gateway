// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"fmt"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
)

func routesConfig(t *testing.T) (*config.Config, *platform.Fake, *localstate.State) {
	t.Helper()
	c, err := config.Parse([]byte(`
interfaces:
  - {label: OUT-0001, addresses: [192.0.2.1/24], gateways: [192.0.2.254]}
  - {label: IN-0001, virtual_router: VR-01, addresses: [10.201.20.1/24]}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      neighbors: [{address: 169.254.1.2, remote_as: 65003, bfd: true}]
    ospf:
      interfaces: [{interface: TUN-0001, area: "0", address_families: [ipv4, ipv6], bfd: true}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`))
	if err != nil {
		t.Fatal(err)
	}
	f := platform.NewFake()
	f.PortList = []platform.Port{{Name: "enX1", MAC: "02:00:00:00:00:01"}, {Name: "enX2", MAC: "02:00:00:00:00:02"}}
	st := &localstate.State{Labels: map[string]localstate.Assignment{
		"OUT-0001": {Device: "enX1", MAC: "02:00:00:00:00:01"}, "IN-0001": {Device: "enX2", MAC: "02:00:00:00:00:02"}}}
	return c, f, st
}

func TestRoutes(t *testing.T) {
	c, f, st := routesConfig(t)
	vr := f.InstanceName(platform.Instance{Kind: platform.VPN, Number: 1})
	out := f.InstanceName(platform.Instance{Kind: platform.Outside, Number: 1})
	tun := f.TunnelDevice(1)
	// As FRR 10.3 gave them in the lab, shortened.
	f.RoutesJSON[0] = fmt.Sprintf(`{"default":{"172.30.103.0/24":[{"prefix":"172.30.103.0/24","protocol":"connected","selected":true,"installed":true,"nexthops":[{"interfaceName":"enX0"}]}]},
	%q:{"0.0.0.0/0":[{"prefix":"0.0.0.0/0","protocol":"kernel","selected":true,"installed":true,"distance":255,"metric":8192,"nexthops":[{"unreachable":true,"reject":true}]}],
	 "10.203.10.0/24":[{"prefix":"10.203.10.0/24","protocol":"ospf","distance":110,"metric":20,"uptime":"00:01:00","nexthops":[{"ip":"169.254.1.2","interfaceName":%q,"active":true}]},
	                   {"prefix":"10.203.10.0/24","protocol":"bgp","selected":true,"installed":true,"distance":20,"metric":77,"uptime":"00:13:17","nexthops":[{"ip":"169.254.1.2","interfaceName":%q,"active":true}]}],
	 "10.201.20.0/24":[{"prefix":"10.201.20.0/24","protocol":"connected","selected":true,"installed":true,"uptime":"00:13:20","nexthops":[{"directlyConnected":true,"interfaceName":"enX2","active":true}]}],
	 "10.201.20.1/32":[{"prefix":"10.201.20.1/32","protocol":"local","selected":true,"installed":true,"nexthops":[{"interfaceName":"enX2"}]}],
	 "169.254.1.0/30":[{"prefix":"169.254.1.0/30","protocol":"connected","selected":true,"installed":true,"nexthops":[{"directlyConnected":true,"interfaceName":%q,"active":true}]}],
	 "10.250.1.0/24":[{"prefix":"10.250.1.0/24","protocol":"static","selected":true,"installed":true,"distance":10,"nexthops":[{"blackhole":true,"active":true}]}]},
	%q:{"0.0.0.0/0":[{"prefix":"0.0.0.0/0","protocol":"static","selected":true,"installed":true,"distance":1,"nexthops":[{"ip":"192.0.2.254","interfaceName":"enX1","active":true}]}]}}`, vr, tun, tun, tun, out)
	f.RoutesJSON[1] = fmt.Sprintf(`{%q:{"fe80::/64":[{"prefix":"fe80::/64","protocol":"connected","selected":true,"installed":true,"nexthops":[{"interfaceName":"enX2"}]}],
	 "fd00:203:10::/64":[{"prefix":"fd00:203:10::/64","protocol":"ospf6","selected":true,"installed":true,"distance":110,"metric":20,"nexthops":[{"ip":"fe80::2","interfaceName":%q,"active":true}]}]}}`, vr, tun)
	e := &Engine{P: f}
	got, more := e.Routes(context.Background(), c, st)
	if more != 0 || len(got) != 7 {
		t.Fatalf("%d more, %+v", more, got)
	}
	// The Virtual Router first, IPv4 before IPv6, by address; the route
	// in use before the one that is not. Device names are labels again.
	want := []string{
		"VR-01 10.201.20.0/24 connected used [{ IN-0001 false}]",
		"VR-01 10.203.10.0/24 bgp used [{169.254.1.2 TUN-0001 false}]",
		"VR-01 10.203.10.0/24 ospf unused [{169.254.1.2 TUN-0001 false}]",
		"VR-01 10.250.1.0/24 static used [{  true}]",
		// a tunnel's own network is in 169.254.0.0/16 and is shown
		"VR-01 169.254.1.0/30 connected used [{ TUN-0001 false}]",
		"VR-01 fd00:203:10::/64 ospf used [{fe80::2 TUN-0001 false}]",
		"OUT-0001 0.0.0.0/0 static used [{192.0.2.254 OUT-0001 false}]",
	}
	for i, r := range got {
		used := "unused"
		if r.Used {
			used = "used"
		}
		if s := fmt.Sprintf("%s %s %s %s %v", r.Instance, r.Destination, r.Origin, used, r.NextHops); s != want[i] {
			t.Errorf("route %d: %s, want %s", i, s, want[i])
		}
	}
	if got[1].Distance != 20 || got[1].Metric != 77 || got[1].Age != "00:13:17" {
		t.Errorf("%+v", got[1])
	}
	f.RoutesJSON = [2]string{"not json", ""}
	if got, _ := e.Routes(context.Background(), c, st); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestBFDSessions(t *testing.T) {
	c, f, st := routesConfig(t)
	vr := f.InstanceName(platform.Instance{Kind: platform.VPN, Number: 1})
	tun := f.TunnelDevice(1)
	f.BFDJSON = fmt.Sprintf(`[{"multihop":false,"peer":"fe80::2","local":"fe80::1","vrf":%q,"interface":%q,"status":"down","downtime":90061},
	 {"multihop":false,"peer":"169.254.1.2","local":"169.254.1.1","vrf":%q,"interface":%q,"status":"up","uptime":798},
	 {"peer":"10.9.9.9","vrf":"elsewhere","status":"up","uptime":5}]`, vr, tun, vr, tun)
	e := &Engine{P: f}
	got := e.BFD(context.Background(), c, st)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if a := got[0]; a.Peer != "169.254.1.2" || a.State != "up" || a.Since != "00:13:18" || a.Interface != "TUN-0001" || a.VirtualRouter != "VR-01" || fmt.Sprint(a.For) != "[BGP OSPF]" {
		t.Errorf("up: %+v", a)
	}
	if a := got[1]; a.Peer != "fe80::2" || a.State != "down" || a.Since != "1d01h01m" || fmt.Sprint(a.For) != "[OSPF]" {
		t.Errorf("down: %+v", a)
	}
	// A configuration without BFD does not ask at all.
	c.VirtualRouters[0].BGP.Neighbors[0].BFD = false
	c.VirtualRouters[0].OSPF.Interfaces[0].BFD = false
	if got := e.BFD(context.Background(), c, st); got != nil {
		t.Errorf("%+v", got)
	}
}
