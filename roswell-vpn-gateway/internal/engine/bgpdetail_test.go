// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"fmt"
	"roswell-vpn-gateway/internal/control"
	"testing"
)

// The report as FRR 10.3 gave it on gw1, shortened: a local route, one
// with everything set, and one with nothing set, for which the defaults
// stand in (D256).
func TestBGPDetailFillsTheDefaults(t *testing.T) {
	text := `{"vrfName":"VR-01","routerId":"10.201.20.1","defaultLocPrf":100,"localAS":65001,"routes":{
	 "10.201.20.0/24":[{"aspath":{"string":"Local","length":0},"origin":"IGP","metric":0,"weight":32768,"valid":true,"sourced":true,"local":true,
	   "bestpath":{"overall":true,"selectionReason":"First path received"},"lastUpdate":{"string":"Mon Nov 16 04:07:09 2026"},"nexthops":[{"ip":"0.0.0.0"}],"peer":{"peerId":"0.0.0.0","routerId":"10.201.20.1"}}],
	 "10.203.10.0/24":[{"aspath":{"string":"65003"},"origin":"IGP","metric":0,"locPrf":150,"weight":200,"valid":true,"bestpath":{"overall":true,"selectionReason":"First path received"},
	   "largeCommunity":{"string":"65001:1:1"},"lastUpdate":{"string":"Mon Nov 16 07:06:24 2026"},"nexthops":[{"ip":"169.254.1.2"}],"peer":{"peerId":"169.254.1.2","routerId":"10.203.10.1","type":"external"}}],
	 "10.214.0.0/24":[{"aspath":{"string":"65009"},"origin":"IGP","valid":true,"bestpath":{"overall":true,"selectionReason":"First path received"},
	   "lastUpdate":{"string":"Mon Nov 16 05:55:38 2026"},"nexthops":[{"ip":"169.254.9.2"}],"peer":{"peerId":"169.254.9.2","routerId":"10.214.0.1","type":"external"}}]}}`
	// With "MED Missing as Worst" a route without a MED counts as the highest (D263).
	for _, r := range func() []control.BGPDetailRoute { _, _, rs := bgpDetail(text, "ipv4", worstMetric); return rs }() {
		if want := r.Prefix == "10.214.0.0/24"; r.MetricDefault != want || (want && r.Metric != 4294967295) || (!want && r.Metric != 0) {
			t.Errorf("missing as worst, %s: MED %d default %v", r.Prefix, r.Metric, r.MetricDefault)
		}
	}
	rid, def, routes := bgpDetail(text, "ipv4", defaultMetric)
	if rid != "10.201.20.1" || def != 100 || len(routes) != 3 {
		t.Fatalf("%s %d %d", rid, def, len(routes))
	}
	var got []string
	for _, r := range routes {
		got = append(got, fmt.Sprintf("%s path[%s] from %s med %d/%v lp %d/%v weight %d/%v best=%v large[%s]", r.Prefix, r.ASPath, r.From,
			r.Metric, r.MetricDefault, r.LocalPref, r.LocalPrefDefault, r.Weight, r.WeightDefault, r.Best, r.LargeCommunity))
	}
	want := []string{
		// local: no local preference in the report, so the default
		"10.201.20.0/24 path[Local] from 0.0.0.0 med 0/false lp 100/true weight 32768/false best=true large[]",
		// everything given: nothing is a default
		"10.203.10.0/24 path[65003] from 169.254.1.2 med 0/false lp 150/false weight 200/false best=true large[65001:1:1]",
		// nothing given: all three are the defaults
		"10.214.0.0/24 path[65009] from 169.254.9.2 med 0/true lp 100/true weight 0/true best=true large[]",
	}
	for i := range want {
		if i >= len(got) || got[i] != want[i] {
			t.Errorf("route %d:\n%v\nwant\n%v", i, got, want)
			break
		}
	}
	if _, _, none := bgpDetail("not json", "ipv4", 0); none != nil {
		t.Error("a report that is no report gives routes")
	}
}
