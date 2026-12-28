// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package bgpopt

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// What a rule of a route map may match and set beyond the few things it
// always could (D227), in the same table as the settings of BGP. A line
// is that of the route map for IPv4; .both() gives the same one for IPv6.

func (o Opt) bgp() Opt   { o.BGP = true; return o }
func (o Opt) words() Opt { o.Words = true; return o }

// BGPOnly reports whether a rule's settings hold something only BGP knows
// of a route.
func BGPOnly(s Set) bool {
	for _, o := range Options(ScopeRouteMap) {
		if o.BGP && s.Has(o.Key) {
			return true
		}
	}
	return false
}

// listed makes "match <what> <list> [exact-match]".
func listed(key, line, exactKey string) func(Set, namer) []string {
	return func(s Set, _ namer) []string {
		if !s.Has(key) {
			return nil
		}
		return []string{words(line, s.Str(key), flag(s, exactKey, "exact-match"))}
	}
}

func onMatch(s Set, _ namer) []string {
	switch s.Str("on_match") {
	case "next":
		return []string{"on-match next"}
	case "goto":
		// Rule n of a route map is the routing daemon's entry 10 × n.
		if n, ok := s.Int("on_match_rule"); ok {
			return []string{fmt.Sprintf("on-match goto %d", 10*n)}
		}
	}
	return nil
}

func largeSet(s Set, _ namer) []string {
	if !s.Has("set_large_communities") {
		return nil
	}
	// Added, or in place of the route's (D390): the one setting, or without
	// it the yes of the form of before.
	additive := ""
	if mode := s.Str("set_large_communities_mode"); mode == "add" || mode == "" && s.Bool("set_large_communities_additive") {
		additive = "additive"
	}
	return []string{words("set large-community", s.Str("set_large_communities"), additive)}
}

func aggregator(s Set, _ namer) []string {
	if !s.Has("set_aggregator_as") {
		return nil
	}
	return []string{words("set aggregator as", numbered(s, "set_aggregator_as"), s.Str("set_aggregator_address"))}
}

var (
	largeCommunity = regexp.MustCompile(`^\d{1,10}:\d{1,10}:\d{1,10}$`)
	extCommunity   = regexp.MustCompile(`^(\d{1,10}|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):\d{1,10}$`)
)

// ValidLargeCommunity and ValidExtCommunity report whether a word is a
// large community (three numbers) or the value of an extended one.
func ValidLargeCommunity(s string) bool {
	if !largeCommunity.MatchString(s) {
		return false
	}
	for _, p := range strings.Split(s, ":") {
		if _, err := strconv.ParseUint(p, 10, 32); err != nil {
			return false
		}
	}
	return true
}
func ValidExtCommunity(s string) bool { return extCommunity.MatchString(s) }

func init() {
	// ---- Match -----------------------------------------------------------
	add(ScopeRouteMap, "match", "BGP Path",
		ref("as_path_list", "AS Path List", RefASPath, "match as-path %s", "any", "").both().bgp(),
		pick("match_origin", "Origin", []Choice{{"igp", "IGP"}, {"egp", "EGP"}, {"incomplete", "Incomplete"}}, "match origin %s", "").both().bgp(),
		num("match_local_preference", "Local Preference", 0, 4294967295, "match local-preference %d", "any", "").both().bgp(),
		text("match_peer", "Received From Peer", "match peer %s", "any", "The address of the neighbor that sent the route.").both().bgp(),
	)
	add(ScopeRouteMap, "match", "BGP Communities",
		ref("community_list", "Community List", RefCommunity, "", "any", "").by(listed("community_list", "match community", "community_exact")).both().bgp(),
		yes("community_exact", "Exact Match", "", "The route has the communities of the list and no other communities.").when("community_list").bgp(),
		ref("large_community_list", "Large Community List", RefLargeCommunity, "", "any", "").by(listed("large_community_list", "match large-community", "large_community_exact")).both().bgp(),
		yes("large_community_exact", "Exact Match (Large)", "", "").when("large_community_list").bgp(),
		ref("extcommunity_list", "Extended Community List", RefExtCommunity, "match extcommunity %s", "any", "").both().bgp(),
	)
	add(ScopeRouteMap, "match", "Route",
		num("match_metric", "Metric", 0, 4294967295, "match metric %d", "any", "The MED of a BGP route, or the cost of an OSPF route.").both(),
		num("match_tag", "Tag", 1, 4294967295, "match tag %d", "any", "").both(),
		pick("match_source_protocol", "Source Protocol", []Choice{{"connected", "Connected"}, {"static", "Static"}, {"kernel", "Kernel"}, {"bgp", "BGP"}, {"ospf", "OSPFv2"}, {"ospf6", "OSPFv3"}}, "match source-protocol %s", "The source of a redistributed route.").both(),
		ref("next_hop_prefix_list", "Next Hop in Prefix List", RefPrefixList, "match ip next-hop prefix-list %s", "any", "").v6("match ipv6 next-hop prefix-list %s"),
		ref("route_source_prefix_list", "Advertising Router in Prefix List", RefPrefixList, "match ip route-source prefix-list %s", "any", "IPv4 routes of BGP only.").bgp(),
	)
	// ---- Set -------------------------------------------------------------
	add(ScopeRouteMap, "set", "BGP Path",
		num("set_weight", "Weight", 0, 4294967295, "set weight %d", "unchanged", "Used only on this gateway. The higher weight wins, before all other comparisons.").both().bgp(),
		pick("set_origin", "Origin", []Choice{{"igp", "IGP"}, {"egp", "EGP"}, {"incomplete", "Incomplete"}}, "set origin %s", "").both().bgp(),
		num("set_as_path_prepend_last_as", "Prepend the Last AS", 1, 10, "set as-path prepend last-as %d", "no", "The number of times that the AS of the neighbor is added again at the start of the path.").both().bgp(),
		Opt{Key: "set_as_path_exclude", Kind: List, Min: 1, Max: 4294967295, Label: "Remove AS Numbers from the Path", FRR: "set as-path exclude %s"}.both().bgp(),
		yes("set_atomic_aggregate", "Atomic Aggregate", "set atomic-aggregate", "").both().bgp(),
		num("set_aggregator_as", "Aggregator AS", 1, 4294967295, "", "unchanged", "").by(aggregator).both().bgp(),
		text("set_aggregator_address", "Aggregator Address", "", "", "IPv4 address format.").when("set_aggregator_as").bgp(),
		text("set_originator_id", "Originator ID", "set originator-id %s", "unchanged", "IPv4 address format.").both().bgp(),
	)
	add(ScopeRouteMap, "set", "BGP Communities",
		yes("set_community_none", "Remove All Communities", "set community none", "").both().bgp(),
		ref("set_comm_list_delete", "Remove the Communities of a List", RefCommunity, "set comm-list %s delete", "none", "").both().bgp(),
		text("set_large_communities", "Large Communities", "", "none", "Each one is three numbers, for example 65001:100:1. Put spaces between them.").by(largeSet).both().bgp().words(),
		pick("set_large_communities_mode", "Large Communities of the Route", []Choice{{"add", "Add to them"}, {"replace", "Replace them"}}, "",
			"Add: the route keeps the large communities that it carries and gets these too. Replace, or not set: the route carries only these.").when("set_large_communities").bgp(),
		// The form of before D390: read, converted by the configuration, not offered.
		yes("set_large_communities_additive", "Add to the Large Communities", "", "").when("set_large_communities").bgp().hidden(),
		ref("set_large_comm_list_delete", "Remove the Large Communities of a List", RefLargeCommunity, "set large-comm-list %s delete", "none", "").both().bgp(),
		text("set_extcommunity_rt", "Extended Communities: Route Target", "set extcommunity rt %s", "none", "For example 65001:100. Put spaces between them.").both().bgp().words(),
		text("set_extcommunity_soo", "Extended Community: Site of Origin", "set extcommunity soo %s", "none", "").both().bgp(),
	)
	add(ScopeRouteMap, "set", "Route",
		num("set_tag", "Tag", 1, 4294967295, "set tag %d", "unchanged", "").both(),
		pick("set_metric_type", "OSPF Metric Type", []Choice{{"type-1", "Type 1"}, {"type-2", "Type 2"}}, "set metric-type %s", "For routes redistributed into OSPF."),
		num("set_distance", "Administrative Distance", 1, 255, "set distance %d", "unchanged", "").both().bgp(),
	)
	add(ScopeRouteMap, "set", "Next Hop",
		text("set_next_hop_ipv4", "IPv4 Next Hop", "set ip next-hop %s", "unchanged", "").bgp(),
		Opt{Key: "set_next_hop_ipv6", Kind: Text, Label: "IPv6 Next Hop", Empty: "unchanged", FRR6: "set ipv6 next-hop global %s", BGP: true},
		Opt{Key: "set_next_hop_peer_address", Kind: Bool, Label: "Next Hop: the Peer's Address", Hint: "Inbound: the address of the neighbor. Outbound: the address of this gateway toward the neighbor.",
			FRR: "set ip next-hop peer-address", FRR6: "set ipv6 next-hop peer-address", BGP: true},
		yes("set_next_hop_unchanged", "Next Hop Unchanged", "set ip next-hop unchanged", "IPv4 routes.").bgp(),
	)
	// ---- Flow ------------------------------------------------------------
	add(ScopeRouteMap, "flow", "After a Match",
		Opt{Key: "on_match", Kind: Enum, Label: "Continue", Choices: []Choice{{"next", "Next Rule"}, {"goto", "Go to Rule"}}, Lines: onMatch, Lines6: onMatch,
			Hint: "By default, the first rule that matches decides. If you continue, the changes of this rule are made, and then the next rules are tried."},
		num("on_match_rule", "Rule Number", 2, 999, "", "", "A later rule of this route map.").when("on_match"),
		ref("call", "Call Route Map", RefRouteMap, "call %s", "none", "That route map must also permit the route.").both(),
	)
	add(ScopeRouteMap, "general", "",
		text("description", "Description", "description %s", "", "").both().words(),
	)
	plainText := regexp.MustCompile(`^[A-Za-z0-9 _.,:/()+-]*$`)
	check(ScopeRouteMap, func(s Set) string {
		v4 := func(key, label string) string {
			if v := s.Str(key); v != "" {
				if a, err := netip.ParseAddr(v); err != nil || !a.Is4() {
					return label + ": the value must be an IPv4 address"
				}
			}
			return ""
		}
		for _, f := range [][2]string{{"set_aggregator_address", "Aggregator Address"}, {"set_originator_id", "Originator ID"}, {"set_next_hop_ipv4", "IPv4 Next Hop"}} {
			if m := v4(f[0], f[1]); m != "" {
				return m
			}
		}
		if v := s.Str("set_next_hop_ipv6"); v != "" {
			if a, err := netip.ParseAddr(v); err != nil || !a.Is6() || a.Zone() != "" {
				return "IPv6 Next Hop: the value must be an IPv6 address"
			}
		}
		if v := s.Str("match_peer"); v != "" {
			if a, err := netip.ParseAddr(v); err != nil || a.Zone() != "" {
				return "Received From Peer: the value must be the address of a neighbor"
			}
		}
		for _, w := range strings.Fields(s.Str("set_large_communities")) {
			if !ValidLargeCommunity(w) {
				return fmt.Sprintf("Large Communities: %q is not three numbers, for example 65001:100:1", w)
			}
		}
		for _, key := range []string{"set_extcommunity_rt", "set_extcommunity_soo"} {
			for _, w := range strings.Fields(s.Str(key)) {
				if !ValidExtCommunity(w) {
					return fmt.Sprintf("Extended Communities: %q does not have the format 65001:100 or 10.0.0.1:100", w)
				}
			}
		}
		if s.Has("set_aggregator_as") && !s.Has("set_aggregator_address") {
			return "Aggregator AS is set without Aggregator Address"
		}
		if s.Str("on_match") == "goto" && !s.Has("on_match_rule") {
			return "Continue: Go to Rule must have a Rule Number"
		}
		if s.Str("on_match") != "goto" && s.Has("on_match_rule") {
			return "Rule Number is used only with Continue: Go to Rule"
		}
		if !plainText.MatchString(s.Str("description")) {
			return "Description: use only letters, digits, spaces and . , : / ( ) + - _"
		}
		n := 0
		for _, k := range []string{"set_next_hop_ipv4", "set_next_hop_peer_address", "set_next_hop_unchanged"} {
			if s.Has(k) {
				n++
			}
		}
		if n > 1 {
			return "Next Hop: select only one of these: an address, the peer's address, or unchanged"
		}
		return ""
	})
}
