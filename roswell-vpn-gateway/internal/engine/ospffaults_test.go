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

// The state of an OSPF neighbor is one word in every report (D389): Full is
// up; 2-Way is up only with a neighbor that is not the designated router or
// its backup, where it is the final state; all else is connecting.
func TestOSPFNeighborStateWord(t *testing.T) {
	for _, c := range []struct{ word, role, state, detail string }{
		{"Full", "DR", "up", "Full"},
		{"Full", "-", "up", "Full"},
		{"Full", "PointToPoint", "up", "Full"},
		{"2-Way", "DROther", "up", "2-Way"},
		{"Twoway", "DROther", "up", "2-Way"}, // OSPFv3's word
		{"2-Way", "DR", "connecting", "2-Way"},
		{"2-Way", "Backup", "connecting", "2-Way"},
		{"2-Way", "-", "connecting", "2-Way"}, // a point-to-point link has no designated router
		{"Twoway", "PointToPoint", "connecting", "2-Way"},
		{"Twoway", "BDR", "connecting", "2-Way"},
		{"ExStart", "DR", "connecting", "ExStart"},
		{"Init", "DROther", "connecting", "Init"},
		{"Down", "DROther", "down", "Down"},
		{"", "", "down", ""},
	} {
		if state, detail := ospfNeighborState(c.word, c.role); state != c.state || detail != c.detail {
			t.Errorf("%q with a neighbor that is %q: %s %q, want %s %q", c.word, c.role, state, detail, c.state, c.detail)
		}
	}
}

const ospfTwoWay = `
virtual_routers:
  - name: VR-01
    ospf:
      interfaces:
        - {interface: TUN-0001, area: "0", network: broadcast, address_families: [ipv4, ipv6]}
        - {interface: TUN-0002, area: "0"}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01, addresses: [169.254.2.1/30]}
`

// The list of neighbors (Overview, the Interfaces tab, "vgw show ospf") and
// the Status page say the same of one neighbor.
func TestOSPFTwoWayIsTheSameInBothReports(t *testing.T) {
	c, err := config.Parse([]byte(ospfTwoWay))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatal(ps)
	}
	f := platform.NewFake()
	inst := f.InstanceName(platform.Instance{Kind: platform.VPN, Number: 1})
	// On the shared network of TUN-0001, the neighbor .3 is not the designated
	// router: 2-Way is final. On the point-to-point TUN-0002, 2-Way is a
	// neighbor that does not go on.
	f.OSPFJSON = [2]string{
		`{"` + inst + `":{"neighbors":{"10.203.10.3":[{"nbrState":"2-Way/DROther","nbrPriority":1,"role":"DROther","upTime":"57.849s","ifaceAddress":"169.254.1.3","ifaceName":"TUN-0001:169.254.1.1"}],
		  "10.203.10.9":[{"nbrState":"2-Way/-","nbrPriority":1,"role":"DROther","upTime":"9.1s","ifaceAddress":"169.254.2.2","ifaceName":"TUN-0002:169.254.2.1"}]}}}`,
		`{"neighbors":[{"neighborId":"10.203.10.3","priority":1,"deadTime":"00:00:32","state":"Twoway","ifState":"DROther","duration":"00:00:55","interfaceName":"TUN-0001","interfaceState":"DROther"}]}`,
	}
	f.OSPFReports = map[string]string{
		inst + " v2 instance": `{"` + inst + `":{"routerId":"10.201.20.1","areas":{"0.0.0.0":{"backbone":true}}}}`,
		inst + " v2 neighbor": `{"` + inst + `":{"neighbors":{"10.203.10.3":[{"ifaceAddress":"169.254.1.3","areaId":"0.0.0.0","ifaceName":"TUN-0001","nbrPriority":1,"nbrState":"2-Way/DROther","role":"DROther"}],
		  "10.203.10.9":[{"ifaceAddress":"169.254.2.2","areaId":"0.0.0.0","ifaceName":"TUN-0002","nbrPriority":1,"nbrState":"2-Way/-","role":"DROther"}]}}}`,
		inst + " v3 instance": `{"routerId":"10.201.20.1","areas":{"0.0.0.0":{}}}`,
		inst + " v3 neighbor": `{"neighbors":[{"neighborId":"10.203.10.3","priority":1,"state":"Twoway","ifState":"DROther","duration":"00:00:55","interfaceName":"TUN-0001"}]}`,
	}
	e := &Engine{P: f}
	short := map[string]OSPFStatus{}
	for _, s := range e.OSPF(context.Background(), c, &localstate.State{Labels: map[string]localstate.Assignment{}}) {
		short[s.Interface+" "+s.Family] = s
	}
	full, err := e.OSPFStatus(context.Background(), c, "VR-01")
	if err != nil {
		t.Fatal(err)
	}
	long := map[string]string{}
	for _, n := range full.Neighbors {
		long[n.Interface+" "+map[int]string{2: "IPv4", 3: "IPv6"}[n.Version]] = n.State + " " + n.Detail
	}
	for key, want := range map[string]string{"TUN-0001 IPv4": "up 2-Way", "TUN-0001 IPv6": "up 2-Way", "TUN-0002 IPv4": "connecting 2-Way"} {
		if got := short[key].State + " " + short[key].Detail; got != want {
			t.Errorf("the list of neighbors, %s: %q, want %q", key, got, want)
		}
		if long[key] != want {
			t.Errorf("the Status page, %s: %q, want %q", key, long[key], want)
		}
	}
}

// With "Passive by Default", an interface with no setting of its own is
// passive, so no neighbor is looked for on it; one that says active is
// looked for.
func TestOSPFPassiveByDefaultAndAnActiveInterface(t *testing.T) {
	c, err := config.Parse([]byte(`
virtual_routers:
  - name: VR-01
    ospf:
      options: {passive_default: true}
      interfaces:
        - {interface: TUN-0001, area: "0", passive: false}
        - {interface: TUN-0002, area: "0"}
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
	e := &Engine{P: platform.NewFake()}
	got := e.OSPF(context.Background(), c, &localstate.State{Labels: map[string]localstate.Assignment{}})
	if len(got) != 1 || got[0].Interface != "TUN-0001" || got[0].State != "down" {
		t.Errorf("only the active interface must be listed: %+v", got)
	}
}

// The Status page names the type of an area in the words of the area's
// form (D390). The configuration says the type where it has the area: the
// routing daemon's report does not name a stub area that takes summaries.
func TestOSPFStatusNamesTheTypeOfAnArea(t *testing.T) {
	c, err := config.Parse([]byte(`
virtual_routers:
  - name: VR-01
    ospf:
      areas:
        - {area: "5", type: stub}
        - {area: "6", type: stub, no_summary: true}
        - {area: "7", type: nssa, no_summary: true}
      interfaces:
        - {interface: TUN-0001, area: "0"}
        - {interface: TUN-0002, area: "5"}
        - {interface: TUN-0003, area: "6"}
        - {interface: TUN-0004, area: "7"}
        - {interface: TUN-0005, area: "8"}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
  - {id: 2, virtual_router: VR-01, addresses: [169.254.2.1/30]}
  - {id: 3, virtual_router: VR-01, addresses: [169.254.3.1/30]}
  - {id: 4, virtual_router: VR-01, addresses: [169.254.4.1/30]}
  - {id: 5, virtual_router: VR-01, addresses: [169.254.5.1/30]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if ps := c.Validate(); len(ps) != 0 {
		t.Fatal(ps)
	}
	f := platform.NewFake()
	inst := f.InstanceName(platform.Instance{Kind: platform.VPN, Number: 1})
	f.OSPFReports = map[string]string{
		inst + " v2 instance": `{"` + inst + `":{"routerId":"10.201.20.1","areas":{"0.0.0.0":{"backbone":true},"0.0.0.5":{},"0.0.0.6":{"stubNoSummary":true},"0.0.0.7":{"nssa":true},"0.0.0.8":{}}}}`,
	}
	st, err := (&Engine{P: f}).OSPFStatus(context.Background(), c, "VR-01")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range st.Areas {
		got[a.Area] = a.Kind
	}
	for area, want := range map[string]string{"0.0.0.0": "Backbone", "0.0.0.5": "Stub", "0.0.0.6": "Totally stubby", "0.0.0.7": "Totally NSSA", "0.0.0.8": "Normal"} {
		if got[area] != want {
			t.Errorf("area %s is %q, want %q", area, got[area], want)
		}
	}
}
