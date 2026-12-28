// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/model"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/vpnrender"
)

// The upgrade safety check (D273). testdata/releases holds, for each
// release, a configuration file as that release wrote it and everything a
// commit of it gave the operating system: the routing daemon's
// configuration, each IKE daemon's, the packet filter, addresses, routes,
// tunnels. This program must read every one of those files and give the
// operating system the same, to the letter. A difference is what an upgrade
// would change on a running gateway: a restarted daemon, a tunnel
// negotiated again, a routing session reset.
//
// The files of a release are recorded once, with
//
//	ROSWELL_RECORD=<release> go test ./internal/engine -run TestReleases
//
// and not changed afterwards. When a difference is wanted, it is a decision
// with an entry in DECISIONS.md that says what an upgrade does to a running
// gateway, and the release's files are recorded again with it.

func TestReleasesGiveTheSameOutput(t *testing.T) {
	root := filepath.Join("testdata", "releases")
	dirs, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) == 0 {
		t.Fatal("no releases to check")
	}
	record := os.Getenv("ROSWELL_RECORD")
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		rel := d.Name()
		t.Run(rel, func(t *testing.T) {
			dir := filepath.Join(root, rel)
			text, err := os.ReadFile(filepath.Join(dir, "shared.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			shared, err := config.ParseShared(text)
			if err != nil {
				t.Fatalf("this program cannot read the configuration of release %s: %v", rel, err)
			}
			peers := map[string]string{}
			if b, err := os.ReadFile(filepath.Join(dir, "peers.json")); err == nil {
				if err := json.Unmarshal(b, &peers); err != nil {
					t.Fatal(err)
				}
			}
			for _, g := range shared.Gateways {
				got, gotTime := releaseOutput(t, shared, g, dir, peers)
				file := filepath.Join(dir, "expected-"+g.Name+".txt")
				// What chrony is given (D372) is in a file of its own, from
				// 1.12.3 on: before, a commit gave chrony nothing.
				timeFile := filepath.Join(dir, "expected-time-"+g.Name+".txt")
				if record == rel {
					if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(timeFile, []byte(gotTime), 0o644); err != nil {
						t.Fatal(err)
					}
					t.Logf("recorded %s and %s", file, timeFile)
					continue
				}
				if want, err := os.ReadFile(timeFile); err == nil && gotTime != string(want) {
					t.Errorf("gateway %s: an upgrade from release %s would change the time servers:\n%s",
						g.Name, rel, firstDifference(string(want), gotTime))
				}
				want, err := os.ReadFile(file)
				if err != nil {
					t.Fatalf("%v (record it once with ROSWELL_RECORD=%s)", err, rel)
				}
				if got != string(want) {
					t.Errorf("gateway %s: an upgrade from release %s would change what is given to the operating system:\n%s",
						g.Name, rel, firstDifference(string(want), got))
				}
			}
		})
	}
}

// releaseOutput commits one gateway's view of the configuration on a
// machine that has nothing yet, and returns everything it was given.
func releaseOutput(t *testing.T, shared *config.Shared, g config.Gateway, dir string, peers map[string]string) (string, string) {
	t.Helper()
	c := shared.View(g.UUID, g.Name)
	var ps []config.Problem
	for _, p := range c.Validate() {
		// IKEv1 is refused at a commit from D328 on, but a running
		// configuration that has it is still applied at the start that
		// follows an upgrade (vgwd does not validate it): what it gives the
		// operating system must not change.
		if strings.Contains(p.Text, model.IKEv1Gone) {
			continue
		}
		ps = append(ps, p)
	}
	if len(ps) != 0 {
		t.Fatalf("gateway %s: this program refuses the configuration: %v", g.Name, ps)
	}
	out, timeText, err := commitOutput(t, c, g.Name, dir, peers)
	if err != nil {
		t.Fatalf("gateway %s: %v", g.Name, err)
	}
	return out, timeText
}

// commitOutput commits a configuration that validation accepted, as the
// gateway named, on a machine that has nothing yet, and returns everything
// it was given, and chrony's sources file (D372) by itself.
func commitOutput(t *testing.T, c *config.Config, name, dir string, peers map[string]string) (string, string, error) {
	t.Helper()
	var st localstate.State
	b, err := os.ReadFile(filepath.Join(dir, "local-"+name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}

	f := platform.NewFake()
	var labels []string
	for l := range st.Labels {
		labels = append(labels, l)
	}
	sort.Slice(labels, func(i, j int) bool { return st.Labels[labels[i]].Device < st.Labels[labels[j]].Device })
	for i, l := range labels {
		a := st.Labels[l]
		p := platform.Port{Name: a.Device, Index: i + 2, MAC: a.MAC, InDefault: true}
		if l == localstate.MgmtLabel {
			p.AdminUp, p.LinkUp, p.DefaultRoute = true, true, true
		}
		f.PortList = append(f.PortList, p)
	}

	var certs []string
	e := &Engine{P: f, Sup: &sup{run: map[string]string{}}}
	e.Resolve = func(host string, v4 bool) (netip.Addr, bool) {
		family := "/6"
		if v4 {
			family = "/4"
		}
		a, err := netip.ParseAddr(peers[host+family])
		return a, err == nil
	}
	// The certificates themselves are not part of a configuration file:
	// which ones each IKE daemon is given is.
	e.Creds = func(in vpnrender.Instance) (map[string][]byte, error) {
		certs = append(certs, fmt.Sprintf("%s: local %v, peer %v, CA %v", in.Outside, in.LocalCerts, in.PeerCerts, in.CAs))
		return map[string][]byte{}, nil
	}
	ctx := context.Background()
	if _, err := e.Apply(ctx, c, &st); err != nil {
		return "", "", err
	}

	var out strings.Builder
	section := func(name, body string) {
		fmt.Fprintf(&out, "==== %s ====\n%s", name, body)
		if !strings.HasSuffix(body, "\n") {
			out.WriteString("\n")
		}
	}
	var lines []string
	ports, _ := f.Ports(ctx)
	for _, p := range ports {
		in := "default"
		if p.In != nil {
			in = p.In.Label()
		}
		lines = append(lines, fmt.Sprintf("%s in %s %v", p.Name, in, p.Addrs))
	}
	section("interfaces", strings.Join(lines, "\n"))
	mgmt := fmt.Sprintf("%+v", f.Mgmt)
	if f.Mgmt.Domain == "" && !f.Mgmt.NoDomain {
		// The domain (D376) is printed only where a configuration sets
		// it, so that the files of earlier releases stay as they were.
		mgmt = strings.Replace(mgmt, " Domain: NoDomain:false", "", 1)
	}
	section("management", mgmt)
	section("devices made", sortedMap(f.Made))
	tun := map[string]string{}
	for id, v := range f.Tun {
		tun[f.TunnelDevice(id)] = v
	}
	section("tunnel interfaces", sortedMap(tun))
	routes := map[string]string{}
	for in, rs := range f.RouteSet {
		routes[in.Label()] = fmt.Sprintf("%v", rs)
	}
	section("kernel routes", sortedMap(routes))
	section("routing daemon", fmt.Sprintf("protocols %+v\n%s", f.Protocols, f.Routing))
	section("packet filter", f.FilterText)
	section("failover", fmt.Sprintf("on %v\n%s", f.FailoverOn, f.Failover))
	section("LLDP", fmt.Sprintf("on %v\n%s", f.LLDPOn, f.LLDP))
	section("SNMP", fmt.Sprintf("on %v\n%s", f.SNMPOn, f.SNMP))
	run, _ := f.IKEServices(ctx)
	section("IKE daemons", strings.Join(run, "\n"))
	sort.Strings(certs)
	section("IKE certificates", strings.Join(certs, "\n"))
	ike := map[string]string{}
	for in, conf := range f.IKEConf {
		ike[in.Label()] = "\n" + conf
	}
	section("IKE configuration", sortedMap(ike))
	timeText := "==== time servers (chrony) ====\n" + platform.ChronySources(f.Time)
	if f.TimeZone != "" {
		// The time zone (D389) is printed only where a configuration sets
		// it, so that the files of earlier releases stay as they were.
		timeText += "==== time zone ====\n" + f.TimeZone + "\n"
	}
	return out.String(), timeText, nil
}

func sortedMap(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %s\n", k, m[k])
	}
	return b.String()
}

// firstDifference shows where two texts part, with the lines around it.
func firstDifference(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	i := 0
	for i < len(w) && i < len(g) && w[i] == g[i] {
		i++
	}
	section := ""
	for j := i; j >= 0; j-- {
		if j < len(w) && strings.HasPrefix(w[j], "==== ") {
			section = w[j]
			break
		}
	}
	from := max(i-3, 0)
	var b strings.Builder
	fmt.Fprintf(&b, "first difference at line %d, in %s\n", i+1, section)
	for j := from; j < i; j++ {
		fmt.Fprintf(&b, "    %s\n", w[j])
	}
	for j := i; j < min(i+4, len(w)); j++ {
		fmt.Fprintf(&b, "  - %s\n", w[j])
	}
	for j := i; j < min(i+4, len(g)); j++ {
		fmt.Fprintf(&b, "  + %s\n", g[j])
	}
	return b.String()
}
