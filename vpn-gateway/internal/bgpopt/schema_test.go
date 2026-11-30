// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package bgpopt

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// full returns a Set with every setting of a scope set to a value of its
// kind; pick chooses among the choices of an Enum.
func full(scope Scope, pick int) Set {
	s := Set{}
	for _, o := range Options(scope) {
		switch o.Kind {
		case Bool:
			s[o.Key] = true
		case Tri:
			s[o.Key] = pick%2 == 0
		case Int:
			s[o.Key] = o.Max
		case Enum:
			s[o.Key] = o.Choices[pick%len(o.Choices)].Value
		case Ref:
			s[o.Key] = "RM"
		case Text:
			s[o.Key] = map[string]string{"cluster_id": "10.0.0.1", "soo": "65001:1", "update_source_address": "10.0.0.1", "shutdown_message": "maintenance",
				"match_peer": "10.0.0.2", "set_aggregator_address": "10.0.0.1", "set_originator_id": "10.0.0.1", "set_large_communities": "65001:100:1", "set_extcommunity_rt": "65001:100",
				"set_extcommunity_soo": "65001:100", "set_next_hop_ipv4": "10.0.0.9", "set_next_hop_ipv6": "2001:db8::9", "description": "test"}[o.Key]
		case List:
			s[o.Key] = []string{"7", "9"}
			if o.Ref != "" {
				s[o.Key] = []string{"VR-02"}
			}
		}
	}
	return s
}

// Every setting has a field (a label), is found by its key, and becomes a
// line for the routing daemon: by itself, through the setting it hangs on,
// or, for the few named here, where the neighbor is written.
func TestEverySettingIsComplete(t *testing.T) {
	if Count() < 140 {
		t.Errorf("the table has %d settings", Count())
	}
	elsewhere := map[string]bool{"remote_as_type": true, "local_as_no_prepend": true, "local_as_replace_as": true, "local_as_dual_as": true, "shutdown_message": true,
		"route_map": true, "backdoor": true, "summary_only": true, "as_set": true, "matching_med_only": true, "origin": true, "suppress_map": true}
	for _, scope := range []Scope{ScopeInstance, ScopeInstanceAF, ScopePeer, ScopePeerAF, ScopeNetwork, ScopeAggregate, ScopeBFD, ScopeOSPF, ScopeOSPFArea, ScopeOSPFIf, ScopeRouteMap} {
		for _, o := range Options(scope) {
			if o.Label == "" || Find(scope, o.Key) != o {
				t.Errorf("%s %s: no label, or not found by its key", scope, o.Key)
			}
			if o.When != "" && Find(scope, o.When) == nil {
				t.Errorf("%s %s hangs on %s, which is not a setting", scope, o.Key, o.When)
			}
			if o.Kind == Enum && len(o.Choices) == 0 {
				t.Errorf("%s %s has no choices", scope, o.Key)
			}
			// The rule a route map goes on to counts with the second choice of Continue.
			if scope == ScopeRouteMap && o.Key == "on_match_rule" {
				continue
			}
			if elsewhere[o.Key] && (scope == ScopePeer || scope == ScopeNetwork || scope == ScopeAggregate) {
				continue
			}
			// Alone, or with what it hangs on, it must change the text.
			with := Set{}
			for k := o; k != nil; k = Find(scope, k.When) {
				with[k.Key] = full(scope, 0)[k.Key]
				if k.When == "" {
					break
				}
			}
			without := Set{}
			for k, v := range with {
				if k != o.Key {
					without[k] = v
				}
			}
			// In either version of OSPF, for its settings.
			a := strings.Join(Render(scope, with, nil), "\n") + "|" + strings.Join(Render6(scope, with, nil), "\n")
			b := strings.Join(Render(scope, without, nil), "\n") + "|" + strings.Join(Render6(scope, without, nil), "\n")
			if a == b {
				// Three settings need a sibling to be said at all.
				if map[string]bool{"distance_internal": true, "distance_local": true, "tcp_keepalive_interval": true, "tcp_keepalive_probes": true, "dampening_reuse": true,
					"dampening_suppress": true, "dampening_max_suppress": true, "max_prefix_restart": true, "addpath_tx_best_selected": true, "advertise_condition": true,
					"advertise_condition_map": true, "bestpath_med_confed": true, "spf_initial_hold": true, "spf_max_hold": true, "distance_inter_area": true, "distance_external": true,
					// written with the kind of the area, where the area is written
					"nssa_translate": true, "nssa_default_originate": true, "nssa_suppress_fa": true, "attribute_unchanged_next_hop": true, "attribute_unchanged_med": true, "allow_as_in": true}[o.Key] {
					continue
				}
				t.Errorf("%s %s changes nothing in the routing daemon's text (%q)", scope, o.Key, a)
			}
		}
	}
}

func TestClean(t *testing.T) {
	s, bad := Clean(ScopePeerAF, map[string]any{"activate": true, "max_prefix": float64(100), "max_prefix_threshold": "80", "max_prefix_action": "warning-only", "route_map_in": " IN ",
		"send_community": "", "as_override": false, "weight": 0})
	if len(bad) != 0 || len(s) != 6 || s["max_prefix"] != int64(100) || s["max_prefix_threshold"] != int64(80) || s.Str("route_map_in") != "IN" || s["weight"] != int64(0) {
		t.Errorf("%v %v", s, bad)
	}
	if got := strings.Join(Render(ScopePeerAF, s, func(kind, v string) string { return v + ".v4" }), "|"); got != "activate|route-map IN.v4 in|maximum-prefix 100 80 warning-only|weight 0" {
		t.Errorf("lines: %s", got)
	}
	for name, in := range map[string]map[string]any{
		"an unknown key":         {"no_such": true},
		"out of range":           {"weight": 70000},
		"not a choice":           {"send_community": "some"},
		"hangs on nothing":       {"max_prefix_threshold": 80},
		"restart without a time": {"max_prefix": 5, "max_prefix_action": "restart"},
		"both ways":              {"allow_as_in": 2, "allow_as_in_origin": true},
	} {
		if _, bad := Clean(ScopePeerAF, in); len(bad) == 0 {
			t.Errorf("%s passed", name)
		}
	}
	if s, bad := Clean(ScopeInstance, map[string]any{"log_neighbor_changes": "off", "confederation_identifier": 65500, "confederation_peers": []any{65501, "65502"}}); len(bad) != 0 ||
		strings.Join(Render(ScopeInstance, s, nil), "|") != "no bgp log-neighbor-changes|bgp confederation identifier 65500|bgp confederation peers 65501 65502|no bgp ebgp-requires-policy" {
		t.Errorf("%v %v %q", s, bad, Render(ScopeInstance, s, nil))
	}
}

// With ROSWELL_BGP_LINES naming a file, every line the table can make is
// written to it as a configuration, to be checked by the routing daemon
// itself (vtysh -C -f).
func TestWriteEveryLine(t *testing.T) {
	path := os.Getenv("ROSWELL_BGP_LINES")
	if path == "" {
		t.Skip("ROSWELL_BGP_LINES is not set")
	}
	var b strings.Builder
	b.WriteString("route-map RM permit 10\nexit\nip prefix-list RM seq 5 permit 0.0.0.0/0\nipv6 prefix-list RM seq 5 permit ::/0\nbfd\n profile RM\n")
	for _, l := range Render(ScopeBFD, full(ScopeBFD, 0), nil) {
		b.WriteString("  " + l + "\n")
	}
	b.WriteString(" exit\nexit\n")
	for pick := 0; pick < 6; pick++ {
		b.WriteString("router bgp 65001 vrf VR-99\n neighbor PG peer-group\n neighbor PG remote-as 65002\n")
		for _, l := range Render(ScopeInstance, full(ScopeInstance, pick), nil) {
			b.WriteString(" " + l + "\n")
		}
		for _, l := range Render(ScopePeer, full(ScopePeer, pick), nil) {
			b.WriteString(" " + PeerLine("PG", l) + "\n")
		}
		for _, fam := range []string{"ipv4", "ipv6"} {
			b.WriteString(" address-family " + fam + " unicast\n")
			for _, l := range Render(ScopeInstanceAF, full(ScopeInstanceAF, pick), nil) {
				b.WriteString("  " + l + "\n")
			}
			for _, l := range Render(ScopePeerAF, full(ScopePeerAF, pick), nil) {
				b.WriteString("  " + PeerLine("PG", l) + "\n")
			}
			net := map[string]string{"ipv4": "10.9.0.0/16", "ipv6": "2001:db8::/32"}[fam]
			b.WriteString("  network " + net + " " + NetworkLine(full(ScopeNetwork, pick), func(_, v string) string { return v }, fam == "ipv4") + "\n")
			b.WriteString("  aggregate-address " + net + " " + AggregateLine(full(ScopeAggregate, pick), func(_, v string) string { return v }) + "\n")
			b.WriteString(" exit-address-family\n")
		}
		b.WriteString("exit\n")
	}
	// OSPF: the instance, an area and an interface, in both versions.
	plain := func(_, v string) string { return v }
	for pick := 0; pick < 4; pick++ {
		b.WriteString("interface dummy-ospf\n")
		for _, l := range Render(ScopeOSPFIf, full(ScopeOSPFIf, pick), plain) {
			b.WriteString(" " + ospfLine("ip ospf", l) + "\n")
		}
		for _, l := range Render6(ScopeOSPFIf, full(ScopeOSPFIf, pick), plain) {
			b.WriteString(" " + ospfLine("ipv6 ospf6", l) + "\n")
		}
		b.WriteString("exit\nrouter ospf vrf VR-99\n")
		for _, l := range Render(ScopeOSPF, full(ScopeOSPF, pick), plain) {
			b.WriteString(" " + l + "\n")
		}
		for _, l := range Render(ScopeOSPFArea, full(ScopeOSPFArea, pick), plain) {
			b.WriteString(" area 0.0.0.5 " + l + "\n")
		}
		b.WriteString(" area 0.0.0.6 nssa translate-always default-information-originate no-summary suppress-fa\nexit\nrouter ospf6 vrf VR-99\n")
		for _, l := range Render6(ScopeOSPF, full(ScopeOSPF, pick), plain) {
			b.WriteString(" " + l + "\n")
		}
		for _, l := range Render6(ScopeOSPFArea, full(ScopeOSPFArea, pick), plain) {
			b.WriteString(" area 0.0.0.5 " + l + "\n")
		}
		b.WriteString(" area 0.0.0.6 nssa default-information-originate no-summary\nexit\n")
	}
	// A rule of a route map with everything it may match and set (D227),
	// and the lists it names.
	b.WriteString("bgp as-path access-list RM seq 5 permit ^65001(_[0-9]+)*_65009$\nbgp as-path access-list RM seq 10 deny _65010_?\n")
	b.WriteString("bgp community-list standard RM seq 5 permit 65001:100 no-export\nbgp community-list expanded RMX seq 5 deny ^65001:[0-9]+$\n")
	b.WriteString("bgp large-community-list standard RM seq 5 permit 65001:100:1\nbgp large-community-list expanded RMX seq 5 permit ^65001:.*\n")
	b.WriteString("bgp extcommunity-list standard RM seq 5 permit rt 65001:100 soo 10.0.0.1:5\nbgp extcommunity-list expanded RMX seq 5 permit 65001:.*\n")
	for pick := 0; pick < 6; pick++ {
		set := full(ScopeRouteMap, pick)
		for k, v := range map[string]string{"match_peer": "10.0.0.2", "set_aggregator_address": "10.0.0.1", "set_originator_id": "10.0.0.1", "set_large_communities": "65001:100:1 65001:100:2",
			"set_extcommunity_rt": "65001:100 10.0.0.1:5", "set_extcommunity_soo": "65001:100", "set_next_hop_ipv4": "10.0.0.9", "set_next_hop_ipv6": "2001:db8::9", "description": "to the peer (test)"} {
			set[k] = v
		}
		set["on_match_rule"] = int64(2)
		// One way of setting the next hop at a time.
		for i, k := range []string{"set_next_hop_ipv4", "set_next_hop_peer_address", "set_next_hop_unchanged"} {
			if i != pick%3 {
				delete(set, k)
			}
		}
		fmt.Fprintf(&b, "route-map RMT%d permit 10\n", pick)
		for _, l := range Render(ScopeRouteMap, set, plain) {
			b.WriteString(" " + l + "\n")
		}
		fmt.Fprintf(&b, "exit\nroute-map RMT%d permit 20\nexit\nroute-map RMS%d permit 10\n", pick, pick)
		for _, l := range Render6(ScopeRouteMap, set, plain) {
			b.WriteString(" " + l + "\n")
		}
		fmt.Fprintf(&b, "exit\nroute-map RMS%d permit 20\nexit\n", pick)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func ospfLine(kw, line string) string {
	if rest, no := strings.CutPrefix(line, "no "); no {
		return "no " + kw + " " + rest
	}
	return kw + " " + line
}
