// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
)

func TestNeighborRoutes(t *testing.T) {
	c, err := config.Parse([]byte(`
route_maps:
  - {name: FROM-B, rules: [{set_local_preference: 250}]}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      neighbors:
        - {address: 169.254.1.2, remote_as: 65003, address_families: [ipv4, ipv6], route_map_in: FROM-B}
        - {address: "fd00:ffff:1::2", remote_as: 65003}
`))
	if err != nil {
		t.Fatal(err)
	}
	f := platform.NewFake()
	inst := f.InstanceName(platform.Instance{Kind: platform.VPN, Number: 1})
	// As FRR 10.3 gave them in the lab, shortened: the three reports each
	// have their own shape.
	f.BGPRoutesJSON = map[string]string{
		inst + " ipv4 169.254.1.2 routes": `{"vrfName":"VR-01","routes":{"10.203.10.0/24":[{"valid":true,"bestpath":true,"network":"10.203.10.0/24","metric":0,"locPrf":250,"path":"65003","nexthops":[{"ip":"169.254.1.2","afi":"ipv4","used":true}]}],
		  "10.203.20.0/24":[{"valid":true,"network":"10.203.20.0/24","locPrf":250,"path":"65003 65009","nexthops":[{"ip":"169.254.1.2"}]}]},"totalRoutes":2}`,
		inst + " ipv4 169.254.1.2 received-routes": `{"receivedRoutes":{"10.203.10.0/24":{"network":"10.203.10.0/24","nextHop":"169.254.1.2","metric":0,"path":"65003"},
		  "10.203.20.0/24":{"network":"10.203.20.0/24","nextHop":"169.254.1.2","path":"65003 65009"},
		  "10.203.99.0/24":{"network":"10.203.99.0/24","nextHop":"169.254.1.2","metric":5,"path":"65003"},
		  "10.201.20.0/24":{"network":"10.201.20.0/24","nextHop":"169.254.1.2","path":"65003 65001"}},"totalPrefixCounter":4}`,
		inst + " ipv4 169.254.1.2 advertised-routes": `{"advertisedRoutes":{"10.201.20.0/24":{"network":"10.201.20.0/24","nextHop":"0.0.0.0","metric":77,"weight":32768,"path":"","origin":"IGP"}},"totalPrefixCounter":1}`,
		inst + " ipv6 169.254.1.2 routes":            `{"routes":{"fd00:203:10::/64":[{"bestpath":true,"network":"fd00:203:10::/64","path":"65003","nexthops":[{"ip":"fe80::2","scope":"link-local"},{"ip":"fd00:ffff:1::2","scope":"global"}]}]}}`,
		// How many it filtered is the routing daemon's own list too (D254).
		inst + " ipv4 169.254.1.2 filtered-routes": `{"receivedRoutes":{"10.203.99.0/24":{"network":"10.203.99.0/24","nextHop":"169.254.1.2","metric":5,"path":"65003","valid":true,"best":true}},"totalPrefixCounter":4,"filteredPrefixCounter":1}`,
		inst + " ipv6 169.254.1.2 received-routes": `{ "warning": "Inbound soft reconfiguration not enabled" }`,
		inst + " ipv4 169.254.1.2 prefix-counts":   `{"prefixCountsFor":"169.254.1.2","multiProtocol":"ipv4Unicast","pfxCounter":2,"ribTableWalkCounters":{"Adj-in":4,"Damped":0,"Valid":2,"Useable":2}}`,
	}
	e := &Engine{P: f}
	got, err := e.NeighborRoutes(context.Background(), c, "VR-01", "169.254.1.2")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, r := range got.Received {
		lines = append(lines, fmt.Sprintf("%s via %s path[%s] lp%d med%d accepted=%v best=%v", r.Prefix, r.NextHop, r.ASPath, r.LocalPref, r.Metric, r.Accepted, r.Best))
	}
	want := []string{
		// Two lists, each as the routing daemon gives it: what is in the BGP
		// table (accepted=true), and everything the neighbor sent before
		// policy, its own route coming back among them.
		"10.201.20.0/24 via 169.254.1.2 path[65003 65001] lp-1 med-1 accepted=false best=false",
		"10.203.10.0/24 via 169.254.1.2 path[65003] lp250 med0 accepted=true best=true",
		"10.203.10.0/24 via 169.254.1.2 path[65003] lp-1 med0 accepted=false best=false",
		"10.203.20.0/24 via 169.254.1.2 path[65003 65009] lp250 med-1 accepted=true best=false",
		"10.203.20.0/24 via 169.254.1.2 path[65003 65009] lp-1 med-1 accepted=false best=false",
		"10.203.99.0/24 via 169.254.1.2 path[65003] lp-1 med5 accepted=false best=false",
		// IPv4 before IPv6; of two next hops the global one
		"fd00:203:10::/64 via fd00:ffff:1::2 path[65003] lp-1 med-1 accepted=true best=true",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("received:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	// For one family the routing daemon has no such list: that is reported, not hidden.
	if got.Refused != 1 || got.RefusedKnown || got.RouteMapIn != "FROM-B" {
		t.Errorf("%+v", got)
	}
	// The routing daemon's own filtered list and prefix counts, as given.
	if len(got.Filtered) != 1 || got.Filtered[0].Prefix != "10.203.99.0/24" || got.Filtered[0].Best {
		t.Errorf("filtered: %+v", got.Filtered)
	}
	if fmt.Sprint(got.Counts) != "[{ipv4 PfxCt 2} {ipv4 Adj-in 4} {ipv4 Damped 0} {ipv4 Valid 2} {ipv4 Useable 2}]" {
		t.Errorf("counts: %v", got.Counts)
	}
	if len(got.Sent) != 1 || got.Sent[0].Prefix != "10.201.20.0/24" || got.Sent[0].Metric != 77 || got.Sent[0].ASPath != "" {
		t.Errorf("sent: %+v", got.Sent)
	}
	// A neighbor the routing daemon has an empty list for.
	f.BGPRoutesJSON[inst+" ipv6 fd00:ffff:1::2 received-routes"] = `{"receivedRoutes":{},"totalPrefixCounter":0}`
	f.BGPRoutesJSON[inst+" ipv6 fd00:ffff:1::2 routes"] = `{"routes":{"fd00:203:10::/64":[{"bestpath":true,"network":"fd00:203:10::/64","path":"65003","nexthops":[{"ip":"fd00:ffff:1::2","scope":"global"}]}]}}`
	got, err = e.NeighborRoutes(context.Background(), c, "VR-01", "fd00:ffff:1:0::2")
	if err != nil || len(got.Received) != 1 || !got.RefusedKnown || got.Refused != 0 || got.Neighbor != "fd00:ffff:1::2" {
		t.Errorf("%v %+v", err, got)
	}
	// Only a configured neighbor of that Virtual Router can be asked about.
	for _, bad := range [][2]string{{"VR-01", "10.9.9.9"}, {"VR-01", "x; show run"}, {"VR-02", "169.254.1.2"}} {
		if _, err := e.NeighborRoutes(context.Background(), c, bad[0], bad[1]); err == nil {
			t.Errorf("%v was answered", bad)
		}
	}
}

func TestBGPStatus(t *testing.T) {
	c, err := config.Parse([]byte(`
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      neighbors:
        - {address: 169.254.1.2, remote_as: 65003, description: site B, bfd: true}
        - {address: 169.254.2.2, remote_as: 65003, enabled: false}
`))
	if err != nil {
		t.Fatal(err)
	}
	f := platform.NewFake()
	inst := f.InstanceName(platform.Instance{Kind: platform.VPN, Number: 1})
	f.BGPJSON = `{"` + inst + `":{"ipv4Unicast":{"peers":{"169.254.1.2":{"state":"Established","peerUptime":"00:07:24","pfxRcd":1,"pfxSnt":2,"msgRcvd":100,"msgSent":101}}}}}`
	// As FRR 10.3 gave them in the lab, shortened.
	f.BGPRoutesJSON = map[string]string{
		inst + " ipv4 table": `{"routerId":"10.201.20.1","localAS":65001,"routes":{
		  "10.203.10.0/24":[{"valid":true,"network":"10.203.10.0/24","peerId":"169.254.2.2","path":"65003 65009","origin":"IGP","nexthops":[{"ip":"169.254.2.2","used":true}]},
		    {"valid":true,"bestpath":true,"selectionReason":"AS Path","network":"10.203.10.0/24","metric":0,"weight":0,"peerId":"169.254.1.2","path":"65003","origin":"IGP","nexthops":[{"ip":"169.254.1.2","used":true}]}],
		  "10.201.20.0/24":[{"valid":true,"bestpath":true,"selectionReason":"First path received","metric":0,"weight":32768,"peerId":"(unspec)","path":"","origin":"IGP","nexthops":[{"ip":"0.0.0.0","used":true}]}]}}`,
		inst + " 169.254.1.2 detail": `{"169.254.1.2":{"remoteAs":65003,"localAs":65001,"nbrExternalLink":true,"hostname":"roswell-build","peerGroup":"SITE-B","remoteRouterId":"10.203.10.1","bgpState":"Established",
		  "bgpTimerUpString":"00:07:24","bgpTimerHoldTimeMsecs":30000,"bgpTimerKeepAliveIntervalMsecs":10000,"neighborCapabilities":{"4byteAs":"advertisedAndReceived","addPath":{"ipv4Unicast":{"rxAdvertised":true}}},
		  "gracefulRestartInfo":{"localGrMode":"Helper*","remoteGrMode":"Helper"},"messageStats":{"opensSent":9,"opensRecv":6,"updatesSent":6,"updatesRecv":7,"totalSent":120,"totalRecv":119},
		  "prefixStats":{"inboundFiltered":1,"aspathLoop":2},"addressFamilyInfo":{"ipv4Unicast":{"acceptedPrefixCounter":1,"sentPrefixCounter":2}},"connectionsEstablished":4,"connectionsDropped":3,
		  "lastResetTimerMsecs":445000,"lastResetDueTo":"No AFI/SAFI activated for peer","hostLocal":"169.254.1.1","portLocal":179,"hostForeign":"169.254.1.2","portForeign":32938,
		  "peerBfdInfo":{"detectMultiplier":3,"rxMinInterval":300,"txMinInterval":300,"status":"Up"}}}`,
	}
	e := &Engine{P: f}
	st, err := e.BGPStatus(context.Background(), c, "VR-01", "169.254.1.2")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Running || st.LocalAS != 65001 || st.RouterID != "10.201.20.1" || len(st.Peers) != 2 {
		t.Fatalf("the instance: %+v", st)
	}
	if p := st.Peers[0]; p.State != "up" || p.Since != "00:07:24" || p.Received != 1 || p.Sent != 2 || p.MsgReceived != 100 || !p.BFD || p.Description != "site B" {
		t.Errorf("the first peer: %+v", p)
	}
	if st.Peers[1].State != "disabled" {
		t.Errorf("a disabled peer: %+v", st.Peers[1])
	}
	// The table: networks in order, the best path of each first.
	if len(st.Routes) != 3 || st.Routes[0].Prefix != "10.201.20.0/24" || st.Routes[0].From != "" || st.Routes[0].Weight != 32768 ||
		st.Routes[1].From != "169.254.1.2" || !st.Routes[1].Best || st.Routes[1].Reason != "AS Path" || st.Routes[1].Metric != 0 || st.Routes[1].LocalPref != -1 ||
		st.Routes[2].From != "169.254.2.2" || st.Routes[2].Best || st.Routes[2].Metric != -1 || st.Routes[2].ASPath != "65003 65009" {
		t.Errorf("the table: %+v", st.Routes)
	}
	d := st.Peer
	if d == nil || !d.Found || d.State != "up" || d.Since != "00:07:24" || !d.External || d.RemoteRouterID != "10.203.10.1" || d.Profile != "SITE-B" || d.HoldTime != 30 || d.Keepalive != 10 ||
		d.LocalAddress != "169.254.1.1:179" || d.RemoteAddress != "169.254.1.2:32938" || d.Established != 4 || d.Dropped != 3 || d.LastResetAgo != "00:07:25" || d.BFD != "up, 3 × 300 ms" || d.GRLocal != "Helper*" {
		t.Fatalf("the peer: %+v", d)
	}
	if len(d.Capabilities) != 2 || d.Capabilities[0] != "4byte as: advertised and received" || d.Capabilities[1] != "add path" {
		t.Errorf("capabilities: %q", d.Capabilities)
	}
	if d.Messages[1].Kind != "Update" || d.Messages[1].Sent != 6 || d.Messages[1].Received != 7 || len(d.Families) != 1 || d.Families[0].Accepted != 1 || d.Dropped4[0].N != 1 || d.Dropped4[1].N != 2 {
		t.Errorf("counts: %+v %+v %+v", d.Messages, d.Families, d.Dropped4)
	}
	// A neighbor the routing daemon does not know, and one that is none.
	if st, err = e.BGPStatus(context.Background(), c, "VR-01", "169.254.2.2"); err != nil || st.Peer == nil || st.Peer.Found {
		t.Errorf("a neighbor without a report: %v %+v", err, st)
	}
	if _, err = e.BGPStatus(context.Background(), c, "VR-01", "10.9.9.9"); err == nil {
		t.Error("a stranger is a neighbor")
	}
	// Acting on a session (D228): only for a neighbor in force, enabled,
	// and only the three things there are.
	if err := e.BGPClear(context.Background(), c, "VR-01", "169.254.1.2", platform.BGPClearIn); err != nil || len(f.BGPCleared) != 1 || f.BGPCleared[0] != inst+" 169.254.1.2 in" {
		t.Errorf("clear: %v %q", err, f.BGPCleared)
	}
	for _, bad := range [][2]string{{"169.254.2.2", "session"}, {"10.9.9.9", "out"}, {"169.254.1.2", "all"}, {"169.254.1.2; reload", "in"}} {
		if err := e.BGPClear(context.Background(), c, "VR-01", bad[0], bad[1]); err == nil {
			t.Errorf("%v was done", bad)
		}
	}
	if len(f.BGPCleared) != 1 {
		t.Errorf("more was done: %q", f.BGPCleared)
	}
}

// What a neighbor leaves to its peer profile is reported as its own: the
// remote AS and BFD (found in the lab with gw2's sessions, D230).
func TestNeighborsTakeFromTheirPeerProfile(t *testing.T) {
	c, err := config.Parse([]byte(`
bgp_peer_profiles:
  - {name: SITE-B, remote_as: 65003, bfd: true}
virtual_routers:
  - name: VR-01
    bgp:
      asn: 65001
      neighbors:
        - {address: 169.254.2.2, peer_profile: SITE-B}
`))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{P: platform.NewFake()}
	if n := e.Neighbors(context.Background(), c); len(n) != 1 || n[0].RemoteAS != 65003 || !n[0].BFD {
		t.Errorf("%+v", n)
	}
}
