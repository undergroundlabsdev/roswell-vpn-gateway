// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
)

// The reports are as FRR 10.3 gave them in the lab, shortened.
func TestOSPFStatus(t *testing.T) {
	c, err := config.Parse([]byte(`
virtual_routers:
  - name: VR-01
    ospf:
      interfaces: [{interface: TUN-0001, area: "0"}]
  - name: VR-02
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
`))
	if err != nil {
		t.Fatal(err)
	}
	f := platform.NewFake()
	inst := f.InstanceName(platform.Instance{Kind: platform.VPN, Number: 1})
	f.OSPFReports = map[string]string{
		inst + " v2 instance": `{"` + inst + `":{"routerId":"10.201.20.1","spfLastExecutedMsecs":8359552,"asbrRouter":"injectingExternalRoutingInformation","lsaExternalCounter":3,
		  "areas":{"0.0.0.0":{"backbone":true,"areaIfTotalCounter":2,"nbrFullAdjacentCounter":1,"spfExecutedCounter":5,"lsaNumber":2}}}}`,
		inst + " v2 neighbor": `{"` + inst + `":{"neighbors":{"10.203.10.1":[{"ifaceAddress":"169.254.1.2","areaId":"0.0.0.0","ifaceName":"TUN-0001","nbrPriority":1,"nbrState":"Full/-","role":"DROther",
		  "stateChangeCounter":5,"lastPrgrsvChangeMsec":8364630,"routerDeadIntervalTimerDueMsec":17603,"peerBfdInfo":{"detectMultiplier":3,"rxMinInterval":300,"status":"Up"}}]}}}`,
		inst + " v2 interface": `{"` + inst + `":{"interfaces":{"LO-0001":{"ifUp":true,"ospfEnabled":true,"area":"0.0.0.0","networkType":"BROADCAST","cost":1,"state":"DR","priority":1,"timerMsecs":10000,"timerDeadSecs":40,"timerPassiveIface":true},
		  "TUN-0001":{"ifUp":true,"ospfEnabled":true,"ipAddress":"169.254.1.1","ipAddressPrefixlen":30,"area":"0.0.0.0","networkType":"POINTOPOINT","cost":1,"state":"Point-To-Point","priority":10,"timerMsecs":5000,"timerDeadSecs":20,"nbrCount":1,"nbrAdjacentCount":1},
		  "enX9":{"ifUp":true,"ospfEnabled":false}}}}`,
		inst + " v2 route": `{"` + inst + `":{"vrfName":"VR-01","vrfId":7,"169.254.1.0/30":{"routeType":"N","cost":1,"area":"0.0.0.0","nexthops":[{"ip":" ","directlyAttachedTo":"TUN-0001"}]},
		  "10.203.10.1":{"routeType":"R ","cost":1,"area":"0.0.0.0","routerType":"asbr","nexthops":[{"ip":"169.254.1.2","via":"TUN-0001"}]},
		  "10.203.10.0/24":{"routeType":"N E2","cost":1,"type2cost":20,"nexthops":[{"ip":"169.254.1.2","via":"TUN-0001"}]}}}`,
		inst + " v2 database": `{"` + inst + `":{"areas":{"0.0.0.0":{"routerLinkStates":[{"lsId":"10.201.20.1","advertisedRouter":"10.201.20.1","lsaAge":1456,"sequenceNumber":"8000000b","numOfRouterLinks":3}],"routerLinkStatesCount":1}},
		  "asExternalLinkStates":[{"lsId":"10.203.10.0","advertisedRouter":"10.203.10.1","lsaAge":1488,"sequenceNumber":"80000005","metricType":"E2","route":"10.203.10.0/24"}]}}`,
		inst + " v3 instance": `{"routerId":"10.201.20.1","spfLastExecutedMsecs":"02:19:29","numberOfAsScopedLsa":2,"areas":{"0.0.0.0":{"numberOfAreaScopedLsa":1,"interfacesAttachedToArea":["LO-0001"]}}}`,
		inst + " v3 neighbor": `{"neighbors":[{"neighborId":"10.203.10.1","priority":1,"deadTime":"00:00:33","state":"ExStart","ifState":"PointToPoint","duration":"00:00:04","interfaceName":"LO-0001"}]}`,
		inst + " v3 interface": `{"LO-0001":{"status":"up","type":"BROADCAST","internetAddress":[{"type":"inet","address":"10.221.1.1/32"},{"type":"inet6","address":"fe80::1/64"}],"attachedToArea":true,"areaId":"0.0.0.0","cost":1,
		  "ospf6InterfaceState":"DR","priority":1,"timerIntervalsConfigHello":10,"timerIntervalsConfigDead":40,"timerPassiveIface":true},"TUN-0002":{"status":"up","type":"BROADCAST"}}`,
		inst + " v3 route": `{"routes":{"fd00:203:10::/64":[{"isBestRoute":true,"destinationType":"N","pathType":"External-2","nextHops":[{"nextHop":"fe80::2","interfaceName":"TUN-0001"}]}]}}`,
		inst + " v3 database": `{"areaScopedLinkStateDb":[{"areaId":"0.0.0.0","lsa":[]}],"interfaceScopedLinkStateDb":[{"areaId":"0.0.0.0","interface":"LO-0001","lsa":[{"type":"Lnk","lsId":"0.0.0.69","advRouter":"10.201.20.1","age":1170,"seqNum":2147483653,"payload":"fe80::1"}]}],
		  "asScopedLinkStateDb":[{"lsa":[{"type":"ASE","lsId":"0.0.0.1","advRouter":"10.201.20.1","age":1170,"seqNum":2147483653,"payload":"fd00:201:20::/64"}]}]}`,
	}
	e := &Engine{P: f}
	st, err := e.OSPFStatus(context.Background(), c, "VR-01")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Running || len(st.Instances) != 2 || st.Instances[0].RouterID != "10.201.20.1" || st.Instances[0].SPFAgo != "02:19:19" || !st.Instances[0].ASBR || st.Instances[1].Version != 3 || st.Instances[1].SPFAgo != "02:19:29" {
		t.Errorf("instances: %+v", st.Instances)
	}
	if len(st.Areas) != 2 || st.Areas[0].Kind != "backbone" || st.Areas[0].Full != 1 || st.Areas[0].SPFRuns != 5 || st.Areas[1].Version != 3 || st.Areas[1].Interfaces != 1 {
		t.Errorf("areas: %+v", st.Areas)
	}
	// Neighbors by interface: OSPFv3 on LO-0001, OSPFv2 on TUN-0001.
	if len(st.Neighbors) != 2 || st.Neighbors[0].Version != 3 || st.Neighbors[0].State != "connecting" || st.Neighbors[0].Detail != "ExStart" {
		t.Fatalf("neighbors: %+v", st.Neighbors)
	}
	if n := st.Neighbors[1]; n.RouterID != "10.203.10.1" || n.Address != "169.254.1.2" || n.State != "up" || n.Detail != "Full" || n.DeadIn != 17 || n.Since != "02:19:24" || n.Changes != 5 || n.BFD != "up, 3 × 300 ms" {
		t.Errorf("the OSPFv2 neighbor: %+v", n)
	}
	// Only interfaces that run OSPF; the times in seconds.
	if len(st.Interfaces) != 3 || st.Interfaces[0].Name != "LO-0001" || !st.Interfaces[0].Passive || st.Interfaces[1].Version != 3 || st.Interfaces[1].Address != "fe80::1/64" ||
		st.Interfaces[2].Name != "TUN-0001" || st.Interfaces[2].Address != "169.254.1.1/30" || st.Interfaces[2].Network != "point-to-point" || st.Interfaces[2].Hello != 5 || st.Interfaces[2].Adjacent != 1 {
		t.Errorf("interfaces: %+v", st.Interfaces)
	}
	// Routes: facts about the instance are no routes; an external route's cost is its own.
	if len(st.Routes) != 4 || st.Routes[0].Destination != "10.203.10.0/24" || st.Routes[0].Kind != "external type 2" || st.Routes[0].Cost != 20 || st.Routes[1].Kind != "router (ASBR)" ||
		st.Routes[2].NextHop != "directly connected" || st.Routes[2].Interface != "TUN-0001" || st.Routes[3].Version != 3 || st.Routes[3].Kind != "external type 2" || st.Routes[3].NextHop != "fe80::2" {
		t.Errorf("routes: %+v", st.Routes)
	}
	if len(st.LSAs) != 4 || st.LSAs[0].Kind != "Router" || st.LSAs[0].Scope != "0.0.0.0" || st.LSAs[0].Detail != "3 links" || st.LSAs[1].Scope != "AS" || st.LSAs[1].Detail != "10.203.10.0/24 E2" ||
		st.LSAs[2].Kind != "Link" || st.LSAs[2].Scope != "LO-0001" || st.LSAs[2].Sequence != "80000005" || st.LSAs[3].Kind != "AS External" {
		t.Errorf("the database: %+v", st.LSAs)
	}
	// A Virtual Router without OSPF, and one there is not.
	if st, err = e.OSPFStatus(context.Background(), c, "VR-02"); err != nil || st.Running || len(st.Neighbors) != 0 {
		t.Errorf("without OSPF: %v %+v", err, st)
	}
	if _, err = e.OSPFStatus(context.Background(), c, "VR-09"); err == nil {
		t.Error("a Virtual Router that is not there has a status")
	}
}
