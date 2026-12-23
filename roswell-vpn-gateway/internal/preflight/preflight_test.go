// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package preflight

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/platform"
)

func good() *platform.Fake {
	f := platform.NewFake()
	f.HostInfo = platform.FakeHost{ID: "debian", Version: "13", Architecture: "amd64", Memory: 2 << 30, Disk: 20 << 30, Root: true}
	f.PortList = []platform.Port{
		{Name: "enX0", AdminUp: true, LinkUp: true, InDefault: true, DefaultRoute: true},
		{Name: "enX1", InDefault: true},
		{Name: "enX2", InDefault: true},
	}
	f.Routes = []platform.DefaultRoute{{Port: "enX0", Gateway: netip.MustParseAddr("10.0.0.1")}}
	return f
}

func failed(r *Report) string {
	var s []string
	for _, f := range r.Findings {
		if !f.OK {
			s = append(s, f.Check+": "+f.Detail)
		}
	}
	return strings.Join(s, "\n")
}

func TestGoodMachinePasses(t *testing.T) {
	f := good()
	r, err := Run(context.Background(), f.HostInfo, f)
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK() {
		t.Fatalf("failed:\n%s", failed(r))
	}
	if r.Management == nil || r.Management.Name != "enX0" {
		t.Fatalf("management = %+v", r.Management)
	}
	if len(f.Log) != 0 {
		t.Fatalf("the checks changed the system: %v", f.Log)
	}
}

func TestMemoryOfATwoGigabyteMachine(t *testing.T) {
	f := good()
	f.HostInfo.Memory = 1970 << 20 // what a 2 GB virtual machine reports
	r, _ := Run(context.Background(), f.HostInfo, f)
	if !r.OK() {
		t.Fatalf("failed:\n%s", failed(r))
	}
	// The finding says why 1.9 GB passes a requirement of 2 GB (D355).
	for _, x := range r.Findings {
		if x.Check == "Memory" && x.Detail != "found 1.9 GB usable. 2 GB of installed memory is necessary, which shows as 1.8 GB usable or more" {
			t.Fatalf("memory: %q", x.Detail)
		}
	}
}

func TestFailures(t *testing.T) {
	cases := map[string]struct {
		change func(*platform.Fake)
		want   string
	}{
		"SSH":            {func(f *platform.Fake) { f.HostInfo.SSH = "/etc/pam.d/sshd is not as Debian has it" }, "SSH server: /etc/pam.d/sshd"},
		"not root":       {func(f *platform.Fake) { f.HostInfo.Root = false }, "Run as root"},
		"debian 12":      {func(f *platform.Fake) { f.HostInfo.Version = "12" }, "Debian 13 is necessary"},
		"ubuntu":         {func(f *platform.Fake) { f.HostInfo.ID = "ubuntu" }, "found Ubuntu 13. Debian 13 is necessary"},
		"32 bit":         {func(f *platform.Fake) { f.HostInfo.Architecture = "386" }, "found 386. The gateway runs only on amd64"},
		"arm64":          {func(f *platform.Fake) { f.HostInfo.Architecture = "arm64" }, "found arm64. The gateway runs only on amd64"},
		"1 GB":           {func(f *platform.Fake) { f.HostInfo.Memory = 1 << 30 }, "2 GB of installed memory is necessary"},
		"full disk":      {func(f *platform.Fake) { f.HostInfo.Disk = 1 << 20 }, "Disk space"},
		"two ports":      {func(f *platform.Fake) { f.PortList = f.PortList[:2] }, "at least 3 are necessary"},
		"two with link":  {func(f *platform.Fake) { f.PortList[1].AdminUp, f.PortList[1].LinkUp = true, true }, "A maximum of one interface with link up is allowed"},
		"none with link": {func(f *platform.Fake) { f.PortList[0].LinkUp = false }, "no interface has link up"},
		"default elsewhere": {func(f *platform.Fake) {
			f.Routes = append(f.Routes, platform.DefaultRoute{Port: "enX2", V6: true})
		}, "also goes through enX2"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := good()
			c.change(f)
			r, err := Run(context.Background(), f.HostInfo, f)
			if err != nil {
				t.Fatal(err)
			}
			if r.OK() || !strings.Contains(failed(r), c.want) {
				t.Fatalf("failed checks:\n%s\nwant one mentioning %q", failed(r), c.want)
			}
		})
	}
}

// A converted machine has its other ports switched on in the hold instance.
// They do not count as "interfaces with link up", so a re-run passes.
func TestRerunOnConvertedMachine(t *testing.T) {
	f := good()
	hold := platform.Instance{Kind: platform.Hold}
	for i := 1; i < len(f.PortList); i++ {
		f.PortList[i].AdminUp, f.PortList[i].LinkUp, f.PortList[i].InDefault, f.PortList[i].In = true, true, false, &hold
	}
	r, _ := Run(context.Background(), f.HostInfo, f)
	if !r.OK() || r.Management.Name != "enX0" {
		t.Fatalf("failed:\n%s", failed(r))
	}
}

// No default route passes with a warning (D302): an offline gateway is
// reached from its own subnet.
func TestNoDefaultRouteWarns(t *testing.T) {
	f := good()
	f.Routes = nil
	r, _ := Run(context.Background(), f.HostInfo, f)
	if !r.OK() {
		t.Fatalf("failed:\n%s", failed(r))
	}
	warned := false
	for _, x := range r.Findings {
		warned = warned || (x.Check == "Default route" && x.Warn && x.Network)
	}
	if !warned {
		t.Fatalf("no warning: %+v", r.Findings)
	}
}

// The machine's own checks are told from those of the management network,
// which the setup wizard shows before that network exists (D305).
func TestMachineOKWithoutNetwork(t *testing.T) {
	f := good()
	f.PortList[0].LinkUp = false
	r, _ := Run(context.Background(), f.HostInfo, f)
	if r.OK() || !r.MachineOK() {
		t.Fatalf("OK %v, MachineOK %v:\n%s", r.OK(), r.MachineOK(), failed(r))
	}
	f.HostInfo.Memory = 1 << 30
	if r, _ := Run(context.Background(), f.HostInfo, f); r.MachineOK() {
		t.Fatal("too little memory passed the machine's checks")
	}
}

// A check that passes says what it found, with the name of the system as
// people write it, and not what it requires: "found debian 13. Debian 13
// is necessary" read like a failure next to [ok].
func TestPassedChecksSayWhatTheyFound(t *testing.T) {
	f := good()
	r, err := Run(context.Background(), f.HostInfo, f)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"Operating system": "found Debian 13", "Architecture": "found amd64"}
	for _, x := range r.Findings {
		if w, ok := want[x.Check]; ok {
			if !x.OK || x.Detail != w {
				t.Errorf("%s: ok %v, %q, want %q", x.Check, x.OK, x.Detail, w)
			}
			delete(want, x.Check)
		}
	}
	if len(want) > 0 {
		t.Errorf("no finding for %v", want)
	}
}
