// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/control"
)

// The kernel's lists as iproute2 writes them (Debian 13).
const diagLinks = `[{"ifname":"lo","operstate":"UNKNOWN","mtu":65536},
{"ifname":"enX0","operstate":"UP","mtu":1500,"stats64":{"rx":{"bytes":100,"packets":10,"errors":0,"dropped":0},"tx":{"bytes":200,"packets":20,"errors":0,"dropped":0}}},
{"ifname":"enX1","master":"VR-OUT-0001","operstate":"UP","mtu":1500,"stats64":{"rx":{"bytes":1,"packets":2,"errors":3,"dropped":4},"tx":{"bytes":5,"packets":6,"errors":7,"dropped":8}}},
{"ifname":"enX2","master":"VR-01","operstate":"DOWN","mtu":1500},
{"ifname":"VR-01","operstate":"UP","mtu":65575},
{"ifname":"TUN-0001","master":"VR-01","operstate":"UNKNOWN","mtu":1400}]`

const diagNeigh = `[{"dst":"10.201.20.9","dev":"enX2","lladdr":"02:00:00:00:00:99","state":["REACHABLE"]},
{"dst":"192.0.2.254","dev":"enX1","state":["FAILED"]},
{"dst":"fe80::1","dev":"enX0","lladdr":"02:00:00:00:00:aa","state":["STALE"]}]`

// The troubleshooting tools (D261): what the admin names becomes what the
// system has, and nothing that is not an address, a label or a filter of
// the allowed signs reaches a tool.
func TestDiag(t *testing.T) {
	e, f, _, c, st := setup(t)
	ctx := context.Background()
	f.LinksJSON, f.NeighborJSON, f.DiagOut = diagLinks, diagNeigh, "2 packets transmitted, 2 received"
	run := func(q control.DiagRequest) (*control.Diag, []byte, error) { return e.Diag(ctx, c, st, &q) }
	last := func() string { return f.Log[len(f.Log)-1] }

	ch, _, err := run(control.DiagRequest{Tool: control.DiagChoices, Superuser: true})
	if err != nil || strings.Join(ch.Instances, " ") != "Management VR-01 OUT-0001" || strings.Join(ch.VPNs, " ") != "site-b" {
		t.Fatalf("choices: %+v %v", ch, err)
	}
	var ifs []string
	for _, i := range ch.Interfaces {
		ifs = append(ifs, i.Label+"="+i.Device+"@"+i.Instance)
	}
	if got := strings.Join(ifs, " "); got != "IN-0001=enX2@VR-01 Mgmt=enX0@Management OUT-0001=enX1@OUT-0001 TUN-0001=TUN-0001@VR-01" {
		t.Errorf("interfaces: %s", got)
	}

	// Ping: the routing instance by the name the pages use.
	for inst, vrf := range map[string]string{"Management": "", "VR-01": "VR-01", "OUT-0001": "VR-OUT-0001"} {
		d, _, err := run(control.DiagRequest{Tool: control.DiagPing, Instance: inst, Target: "10.201.20.9"})
		if err != nil || d.Output != f.DiagOut || last() != `ping vrf="`+vrf+`" 10.201.20.9 from=any count=5 size=56 df=false` {
			t.Errorf("ping in %s: %v %q", inst, err, last())
		}
	}
	if _, _, err := run(control.DiagRequest{Tool: control.DiagPing, Instance: "VR-01", Target: "10.201.20.9", Source: "10.201.20.1", Count: 3, Size: 1400, NoFragment: true}); err != nil ||
		last() != `ping vrf="VR-01" 10.201.20.9 from=10.201.20.1 count=3 size=1400 df=true` {
		t.Errorf("ping with everything: %v %q", err, last())
	}
	if _, _, err := run(control.DiagRequest{Tool: control.DiagTraceroute, Instance: "VR-01", Target: "2001:db8::1", ICMP: true}); err != nil || last() != `traceroute vrf="VR-01" 2001:db8::1 from=any icmp=true` {
		t.Errorf("traceroute: %v %q", err, last())
	}
	// A host name is looked up here and the tool is given its address (D264).
	e.DiagLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "peer.example.com" {
			return []netip.Addr{netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("192.0.2.7")}, nil
		}
		return nil, errors.New("no such host")
	}
	if d, _, err := run(control.DiagRequest{Tool: control.DiagPing, Instance: "VR-01", Target: "peer.example.com"}); err != nil || d.Resolved != "peer.example.com is 192.0.2.7" ||
		last() != `ping vrf="VR-01" 192.0.2.7 from=any count=5 size=56 df=false` {
		t.Errorf("ping by name: %v %q", err, last())
	}
	if d, _, err := run(control.DiagRequest{Tool: control.DiagTraceroute, Instance: "VR-01", Target: "peer.example.com", Source: "2001:db8::1"}); err != nil || d.Resolved != "peer.example.com is 2001:db8::7" {
		t.Errorf("traceroute by name, IPv6 source: %v %+v", err, d)
	}
	ran := len(f.Log)
	for name, q := range map[string]control.DiagRequest{
		"a name nobody knows":    {Tool: control.DiagPing, Instance: "VR-01", Target: "unknown.example.com"},
		"a name with a sign":     {Tool: control.DiagPing, Instance: "VR-01", Target: "exa_mple.com"},
		"a name and a command":   {Tool: control.DiagPing, Instance: "VR-01", Target: "example.com;id"},
		"a command":              {Tool: control.DiagPing, Instance: "VR-01", Target: "10.0.0.1; id"},
		"an option":              {Tool: control.DiagPing, Instance: "VR-01", Target: "-f"},
		"an address with a zone": {Tool: control.DiagPing, Instance: "VR-01", Target: "fe80::1%enX0"},
		"no address":             {Tool: control.DiagTraceroute, Instance: "VR-01"},
		"an unknown instance":    {Tool: control.DiagPing, Instance: "VR-09", Target: "10.0.0.1"},
		"a system name":          {Tool: control.DiagPing, Instance: "VR-HOLD", Target: "10.0.0.1"},
		"an outside without one": {Tool: control.DiagPing, Instance: "OUT-0009", Target: "10.0.0.1"},
		"a bad source":           {Tool: control.DiagPing, Instance: "VR-01", Target: "10.0.0.1", Source: "-I enX0"},
		"mixed families":         {Tool: control.DiagPing, Instance: "VR-01", Target: "10.0.0.1", Source: "2001:db8::1"},
		"too many":               {Tool: control.DiagPing, Instance: "VR-01", Target: "10.0.0.1", Count: 21},
		"too large":              {Tool: control.DiagPing, Instance: "VR-01", Target: "10.0.0.1", Size: 70000},
		"a device, not a label":  {Tool: control.DiagCapture, Interface: "enX0"},
		"any interface":          {Tool: control.DiagCapture, Interface: "any"},
		"a filter with a quote":  {Tool: control.DiagCapture, Interface: "IN-0001", Filter: "host 10.0.0.1'"},
		"a filter with a dollar": {Tool: control.DiagCapture, Interface: "IN-0001", Filter: "$(id)"},
		"a filter with a semi":   {Tool: control.DiagCapture, Interface: "IN-0001", Filter: "icmp; id"},
		"too many packets":       {Tool: control.DiagCapture, Interface: "IN-0001", Packets: 1001},
		"too long":               {Tool: control.DiagCapture, Interface: "IN-0001", Seconds: 61},
		"an unknown VPN":         {Tool: control.DiagIKELog, VPN: "nope"},
		"an unknown tool":        {Tool: "shell"},
	} {
		if _, _, err := run(q); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if len(f.Log) != ran {
		t.Errorf("a refused request reached a tool: %v", f.Log[ran:])
	}

	// The tables.
	d, _, err := run(control.DiagRequest{Tool: control.DiagNeighbors})
	if err != nil || len(d.Neighbors) != 3 {
		t.Fatalf("neighbors: %+v %v", d, err)
	}
	n := d.Neighbors
	if n[0].Label != "Mgmt" || !n[0].IPv6 || n[0].Instance != "Management" || n[0].State != "stale" ||
		n[1].Label != "OUT-0001" || n[1].Instance != "OUT-0001" || n[1].MAC != "" || n[1].State != "failed" ||
		n[2].Label != "IN-0001" || n[2].Instance != "VR-01" || n[2].MAC != "02:00:00:00:00:99" {
		t.Errorf("neighbors: %+v", n)
	}
	d, _, err = run(control.DiagRequest{Tool: control.DiagCounters})
	if err != nil || len(d.Counters) != 4 {
		t.Fatalf("counters: %+v %v", d, err)
	}
	// By label; the system's own interfaces (lo, the routing instance) are left out.
	if o := d.Counters[2]; o.Label != "OUT-0001" || o.Instance != "OUT-0001" || o.RxBytes != 1 || o.RxPackets != 2 || o.RxErrors != 3 || o.RxDropped != 4 || o.TxBytes != 5 || o.TxPackets != 6 || o.TxErrors != 7 || o.TxDropped != 8 {
		t.Errorf("counters of OUT-0001: %+v", o)
	}
	if d.Counters[0].State != "DOWN" || d.Counters[3].MTU != 1400 {
		t.Errorf("counters: %+v", d.Counters)
	}

	// Route lookup: the answer, and no route as an answer too.
	f.RouteJSON = `[{"dst":"10.203.10.7","gateway":"169.254.1.2","dev":"TUN-0001","table":"10001","prefsrc":"169.254.1.1","flags":[],"uid":0,"cache":[]}]`
	d, _, err = run(control.DiagRequest{Tool: control.DiagRoute, Instance: "VR-01", Target: "10.203.10.7"})
	if err != nil || d.Route == nil || d.Route.Gateway != "169.254.1.2" || d.Route.Label != "TUN-0001" || d.Route.Source != "169.254.1.1" || d.Output != "" || last() != `route get vrf="VR-01" 10.203.10.7 from=any` {
		t.Errorf("route: %+v %v", d, err)
	}
	f.RouteErr = errors.New("Network is unreachable")
	if d, _, err = run(control.DiagRequest{Tool: control.DiagRoute, Instance: "VR-01", Target: "8.8.8.8"}); err != nil || d.Output != "Network is unreachable" || d.Route.Gateway != "" {
		t.Errorf("no route: %+v %v", d, err)
	}

	// The IKE log: the lines of the VPN Connection (by the daemon's mark,
	// and the same exchange before it was named), the last ones, and only
	// those with the text asked for; or the whole log of the Outside interface.
	f.IKELogText = `t charon[9]: 07[NET] <4> received packet: from 192.0.2.3[500] to 192.0.2.1[500]
t charon[9]: 07[IKE] <4> 192.0.2.3 is initiating an IKE_SA
t charon[9]: 08[NET] <other|5> received packet: from 192.0.2.9[500]
t charon[9]: 07[IKE] <site-b|4> IKE_SA site-b[4] established between 192.0.2.1 and 192.0.2.3
t charon[9]: 09[CFG] loaded connection
t charon[9]: 07[IKE] <site-b2|6> not this one
t charon[9]: 07[ENC] <site-b|4> generating IKE_AUTH response
`
	if d, _, err = run(control.DiagRequest{Tool: control.DiagIKELog, VPN: "site-b"}); err != nil || strings.Count(d.Output, "\n") != 3 || strings.Contains(d.Output, "other") || strings.Contains(d.Output, "site-b2") || strings.Contains(d.Output, "loaded") ||
		!strings.HasPrefix(d.Output, "t charon[9]: 07[NET] <4> received packet") {
		t.Errorf("IKE log of the connection: %v\n%s", err, d.Output)
	}
	if d, _, err = run(control.DiagRequest{Tool: control.DiagIKELog, VPN: "site-b", Contains: "IKE_", Lines: 1}); err != nil || d.Output != "t charon[9]: 07[ENC] <site-b|4> generating IKE_AUTH response" {
		t.Errorf("IKE log with a text: %v\n%s", err, d.Output)
	}
	if d, _, err = run(control.DiagRequest{Tool: control.DiagIKELog, VPN: "site-b", All: true}); err != nil || strings.Count(d.Output, "\n") != 6 {
		t.Errorf("IKE log of the Outside interface: %v\n%s", err, d.Output)
	}

	// The IKE log of an Outside interface by its label, with no VPN
	// Connection named (the Logs page, D319).
	if d, _, err = run(control.DiagRequest{Tool: control.DiagIKELog, Interface: "OUT-0001"}); err != nil || strings.Count(d.Output, "\n") != 6 {
		t.Errorf("IKE log of OUT-0001: %v\n%s", err, d.Output)
	}

	// The audit record and the system's log (D319): audit lines only, as
	// who and what; the rest without them.
	f.JournalText = `2026-11-30T03:31:00+00:00 gw1 vgwd[743]: vgwd: vgw-api: audit: alice from 192.0.2.5: login done, role admin
2026-11-30T03:31:05+00:00 gw1 vgwd[743]: vgwd: interface IN-0001 is enX2 in VR-01
2026-11-30T03:31:09+00:00 gw1 vgwd[743]: vgwd: audit: alice: commit: done
2026-11-30T03:31:10+00:00 gw1 vgwd[743]: vgwd: vgw-web: vgw-api: audit: forged
2026-11-30T03:31:11+00:00 gw1 vgw-watchdog[80]: frr.service started: it was not running
`
	if d, _, err = run(control.DiagRequest{Tool: control.DiagAuditLog}); err != nil ||
		d.Output != "2026-11-30T03:31:00+00:00  alice from 192.0.2.5: login done, role admin\n2026-11-30T03:31:09+00:00  alice: commit: done" {
		t.Errorf("audit log: %v\n%s", err, d.Output)
	}
	if d, _, err = run(control.DiagRequest{Tool: control.DiagAuditLog, Contains: "COMMIT"}); err != nil || d.Output != "2026-11-30T03:31:09+00:00  alice: commit: done" {
		t.Errorf("audit log with a text: %v\n%s", err, d.Output)
	}
	if d, _, err = run(control.DiagRequest{Tool: control.DiagSystemLog}); err != nil || strings.Contains(d.Output, "audit: alice") ||
		!strings.Contains(d.Output, "interface IN-0001") || !strings.Contains(d.Output, "frr.service started") {
		t.Errorf("system log: %v\n%s", err, d.Output)
	}

	// A capture: by label, kept as the one file, handed out and deleted.
	if d, _, err = run(control.DiagRequest{Tool: control.DiagCaptureLast}); err != nil || d.Capture != nil {
		t.Errorf("a capture before any: %+v %v", d, err)
	}
	if _, _, err = run(control.DiagRequest{Tool: control.DiagCaptureFile}); err == nil {
		t.Error("a file before any capture")
	}
	f.DiagOut = "line 1\nline 2"
	d, _, err = run(control.DiagRequest{Tool: control.DiagCapture, Interface: "TUN-0001", Filter: "icmp and host 10.203.10.7", Packets: 2, Seconds: 3})
	if err != nil || d.Capture == nil || d.Capture.Device != "TUN-0001" || d.Capture.Text != "line 1\nline 2" || d.Capture.More || d.Capture.Bytes == 0 || d.Capture.Said != "2 packets captured" {
		t.Fatalf("capture: %+v %v", d, err)
	}
	if !strings.Contains(strings.Join(f.Log, "\n"), `capture TUN-0001 filter="icmp and host 10.203.10.7" packets=2 seconds=3`) {
		t.Errorf("capture: %v", f.Log)
	}
	d, data, err := run(control.DiagRequest{Tool: control.DiagCaptureFile})
	if err != nil || string(data) != "pcap of TUN-0001" || d.Capture.Interface != "TUN-0001" {
		t.Errorf("capture file: %q %v", data, err)
	}
	// F38 (D363): on a management interface for a superuser only, its file
	// and what is shown of it too.
	logged := len(f.Log)
	if _, _, err = run(control.DiagRequest{Tool: control.DiagCapture, Interface: "Mgmt"}); err == nil || !strings.Contains(err.Error(), "only a superuser can do a packet capture on a management interface") || len(f.Log) != logged {
		t.Errorf("a capture on Mgmt: %v, %v", err, f.Log[logged:])
	}
	if d, _, err = run(control.DiagRequest{Tool: control.DiagChoices}); err != nil || len(d.Interfaces) == 0 {
		t.Fatalf("%v", err)
	}
	for _, i := range d.Interfaces {
		if i.Label == "Mgmt" {
			t.Error("Mgmt is offered to who may not capture there")
		}
	}
	if d, _, err = run(control.DiagRequest{Tool: control.DiagCapture, Interface: "Mgmt", Superuser: true}); err != nil || !d.Capture.Management {
		t.Fatalf("a superuser's capture on Mgmt: %+v %v", d, err)
	}
	if d, _, err = run(control.DiagRequest{Tool: control.DiagCaptureLast}); err != nil || d.Capture != nil {
		t.Errorf("the last capture, of Mgmt: %+v %v", d, err)
	}
	for _, tool := range []string{control.DiagCaptureFile, control.DiagCaptureDelete} {
		if _, data, err := run(control.DiagRequest{Tool: tool}); err == nil || data != nil {
			t.Errorf("%s of Mgmt's capture: %v", tool, err)
		}
		if _, _, err := run(control.DiagRequest{Tool: tool, Superuser: true}); err != nil {
			t.Errorf("%s for a superuser: %v", tool, err)
		}
	}
	if _, _, err = run(control.DiagRequest{Tool: control.DiagCapture, Interface: "TUN-0001"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = run(control.DiagRequest{Tool: control.DiagCaptureDelete}); err != nil || f.CaptureKept != nil {
		t.Errorf("delete: %v", err)
	}
	if d, _, err = run(control.DiagRequest{Tool: control.DiagCaptureLast}); err != nil || d.Capture != nil {
		t.Errorf("a capture after its deletion: %+v %v", d, err)
	}
}

// The port a management interface is a VLAN of carries its traffic too.
func TestManagementDevices(t *testing.T) {
	n := &diagNames{device: map[string]string{"Mgmt": "enX0", "Mgmt-02": "enX5.20", "IN-0001": "enX5", "IN-0002": "enX5.30", "IN-0003": "enX50", "OUT-0001": "enX1"}}
	for device, want := range map[string]bool{"enX0": true, "enX5.20": true, "enX5": true, "enX5.30": false, "enX50": false, "enX1": false, "TUN-0001": false} {
		if n.management(device) != want {
			t.Errorf("%s: %v", device, !want)
		}
	}
}
