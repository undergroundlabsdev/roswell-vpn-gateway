// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package netif

import (
	"context"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
)

func fourPorts() *platform.Fake {
	f := platform.NewFake()
	f.PortList = []platform.Port{
		{Name: "enX0", MAC: "02:00:00:00:00:00", AdminUp: true, LinkUp: true, InDefault: true, DefaultRoute: true,
			Addrs: []netip.Prefix{netip.MustParsePrefix("172.30.103.11/24")}},
		{Name: "enX1", MAC: "02:00:00:00:00:01", InDefault: true},
		{Name: "enX2", MAC: "02:00:00:00:00:02", InDefault: true},
		{Name: "enX3", MAC: "02:00:00:00:00:03", InDefault: true},
	}
	f.Routes = []platform.DefaultRoute{{Port: "enX0", Gateway: netip.MustParseAddr("172.30.103.1")}}
	return f
}

var mgmt = localstate.Assignment{Device: "enX0", MAC: "02:00:00:00:00:00"}

func TestFirstPlacement(t *testing.T) {
	f, ctx := fourPorts(), context.Background()
	p, err := MakePlan(ctx, f, mgmt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Apply(ctx, f); err != nil {
		t.Fatal(err)
	}
	want := []string{"isolate management", "instance VR-HOLD", "instance VR-OUT-0001", "instance VR-01",
		"hold enX1", "hold enX2", "hold enX3"}
	if !reflect.DeepEqual(f.Log, want) {
		t.Fatalf("log = %v\nwant  %v", f.Log, want)
	}
	// The management interface is exactly as it was.
	ports, _ := f.Ports(ctx)
	m := ports[0]
	if !m.InDefault || m.In != nil || len(m.Addrs) != 1 || !m.DefaultRoute {
		t.Fatalf("management interface changed: %+v", m)
	}
}

func TestSecondRunChangesNothing(t *testing.T) {
	f, ctx := fourPorts(), context.Background()
	p, _ := MakePlan(ctx, f, mgmt, nil)
	if err := p.Apply(ctx, f); err != nil {
		t.Fatal(err)
	}
	f.Log = nil
	p, err := MakePlan(ctx, f, mgmt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := p.Changes(); len(c) != 0 {
		t.Fatalf("second plan has changes: %v", c)
	}
	if err := p.Apply(ctx, f); err != nil {
		t.Fatal(err)
	}
	if len(f.Log) != 0 {
		t.Fatalf("second run changed the system: %v", f.Log)
	}
}

func TestRefusesWhenManagementIsUncertain(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		mgmt   localstate.Assignment
		change func(*platform.Fake)
		want   string
	}{
		"missing":      {localstate.Assignment{Device: "eth9", MAC: "02:00:00:00:00:00"}, nil, "not found"},
		"replaced":     {localstate.Assignment{Device: "enX0", MAC: "02:00:00:00:00:99"}, nil, "replaced"},
		"moved":        {mgmt, func(f *platform.Fake) { f.PortList[0].InDefault = false }, "default routing instance"},
		"second route": {mgmt, func(f *platform.Fake) { f.PortList[2].DefaultRoute = true }, "default route"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := fourPorts()
			if c.change != nil {
				c.change(f)
			}
			_, err := MakePlan(ctx, f, c.mgmt, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}
			if len(f.Log) != 0 {
				t.Fatalf("system changed although the plan was refused: %v", f.Log)
			}
		})
	}
}

func TestAssignedPortIsLeftAlone(t *testing.T) {
	f, ctx := fourPorts(), context.Background()
	out := platform.Instance{Kind: platform.Outside, Number: 1}
	f.PortList[1].InDefault, f.PortList[1].In = false, &out
	p, err := MakePlan(ctx, f, mgmt, map[string]bool{"enX1": true})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Apply(ctx, f); err != nil {
		t.Fatal(err)
	}
	for _, l := range f.Log {
		if l == "hold enX1" {
			t.Fatal("a port with a role was moved to hold")
		}
	}
}

func TestReturningPortLosesItsAddresses(t *testing.T) {
	f, ctx := fourPorts(), context.Background()
	p, _ := MakePlan(ctx, f, mgmt, nil)
	_ = p.Apply(ctx, f)
	// A port that had a role comes back with an address on it.
	f.PortList[1].Addrs = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}
	p, _ = MakePlan(ctx, f, mgmt, nil)
	if c := p.Changes(); len(c) != 1 || !strings.Contains(c[0], "enX1") {
		t.Fatalf("changes = %v", c)
	}
	if err := p.Apply(ctx, f); err != nil {
		t.Fatal(err)
	}
	ports, _ := f.Ports(ctx)
	if len(ports[1].Addrs) != 0 {
		t.Fatal("address kept on a held port")
	}
}

func TestApplyStopsAtFirstFailure(t *testing.T) {
	f, ctx := fourPorts(), context.Background()
	f.FailOn = "hold enX2"
	p, _ := MakePlan(ctx, f, mgmt, nil)
	err := p.Apply(ctx, f)
	if err == nil || !strings.Contains(err.Error(), "enX2") {
		t.Fatalf("err = %v", err)
	}
	for _, l := range f.Log {
		if l == "hold enX3" {
			t.Fatal("continued after a failure")
		}
	}
}
