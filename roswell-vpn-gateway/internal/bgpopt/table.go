// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package bgpopt

import (
	"fmt"
	"strings"
)

// The table (D211). Tab and section are where the field is on the pages;
// the order here is the order there.

type namer = func(kind, value string) string

func words(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}

func flag(s Set, key, word string) string {
	if s.Bool(key) {
		return word
	}
	return ""
}

func numbered(s Set, key string) string {
	if n, ok := s.Int(key); ok {
		return fmt.Sprint(n)
	}
	return ""
}

// dampening makes the line of the instance ("bgp dampening") or of a
// neighbor ("dampening").
func dampening(word string) func(s Set, _ namer) []string {
	return func(s Set, _ namer) []string { return dampeningLine(word, s) }
}

func dampeningLine(word string, s Set) []string {
	if !s.Bool("dampening") {
		return nil
	}
	line := word
	if h := numbered(s, "dampening_half_life"); h != "" {
		line += " " + h
		if r, sp, m := numbered(s, "dampening_reuse"), numbered(s, "dampening_suppress"), numbered(s, "dampening_max_suppress"); r != "" && sp != "" && m != "" {
			line += " " + r + " " + sp + " " + m
		}
	}
	return []string{line}
}

func dampeningCheck(s Set) string {
	n := 0
	for _, k := range []string{"dampening_reuse", "dampening_suppress", "dampening_max_suppress"} {
		if s.Has(k) {
			n++
		}
	}
	if n != 0 && (n != 3 || !s.Has("dampening_half_life")) {
		return "dampening: set the half-life alone, or set the half-life with the reuse, suppress and maximum suppress values together"
	}
	return ""
}

func dampeningOpts(word string, max int64) []Opt {
	return []Opt{
		yes("dampening", "Route Flap Dampening", "", "Suppresses a route that flaps (RFC 2439).").by(dampening(word)),
		num("dampening_half_life", "Half-Life", 1, 45, "", "15", "The number of minutes after which the penalty of a route decreases by half.").when("dampening"),
		num("dampening_reuse", "Reuse Limit", 1, 20000, "", "750", "When the penalty of a suppressed route is less than this value, the route is used again.").when("dampening"),
		num("dampening_suppress", "Suppress Limit", 1, max, "", "2000", "When the penalty of a route is more than this value, the route is suppressed.").when("dampening"),
		num("dampening_max_suppress", "Maximum Suppress Time", 1, 255, "", "60", "Minutes.").when("dampening"),
	}
}

func init() {
	// ---- The instance ----------------------------------------------------
	add(ScopeInstance, "general", "Sessions",
		yes("shutdown", "Administrative Shutdown", "", "Stops all sessions. The BGP configuration stays.").by(func(s Set, _ namer) []string {
			if !s.Bool("shutdown") {
				return nil
			}
			return []string{words("bgp shutdown", prefixed("message", s.Str("shutdown_message")))}
		}),
		text("shutdown_message", "Shutdown Message", "", "", "Sent in the Cease notification.").when("shutdown").hidden(),
		tri("log_neighbor_changes", "Log Neighbor Changes", "bgp log-neighbor-changes", ""),
		tri("show_hostname", "Show Hostname", "bgp default show-hostname", ""),
		tri("show_nexthop_hostname", "Show Next-Hop Hostname", "bgp default show-nexthop-hostname", ""),
		tri("default_software_version_capability", "Software Version Capability (default for neighbors)", "bgp default software-version-capability", ""),
		tri("default_dynamic_capability", "Dynamic Capability (default for neighbors)", "bgp default dynamic-capability", ""),
	)
	add(ScopeInstance, "timers", "Protocol Timers",
		num("minimum_holdtime", "Minimum Hold Time", 1, 65535, "bgp minimum-holdtime %d", "any", "Seconds. The gateway refuses a neighbor that offers a lower value."),
		num("update_delay", "Update Delay", 0, 3600, "", "0", "Seconds after startup before the first best-path calculation.").by(func(s Set, _ namer) []string {
			if !s.Has("update_delay") {
				return nil
			}
			return []string{words("update-delay", numbered(s, "update_delay"), numbered(s, "update_delay_establish_wait"))}
		}),
		num("update_delay_establish_wait", "Establish Wait", 1, 3600, "", "", "Seconds to wait for neighbors to reach Established.").when("update_delay"),
		num("coalesce_time", "Coalesce Time", 0, 4294967295, "coalesce-time %d", "automatic", "The number of milliseconds that updates are collected before they are sent."),
		num("route_map_delay_timer", "Route Map Delay Timer", 0, 600, "bgp route-map delay-timer %d", "5", "Seconds before a changed route map is used. 0: never automatically."),
		num("conditional_advertisement_timer", "Conditional Advertisement Timer", 5, 240, "bgp conditional-advertisement timer %d", "60", "Seconds between checks of the conditions."),
		num("default_originate_timer", "Default Originate Timer", 0, 65535, "bgp default-originate timer %d", "5", "Seconds between checks of a default route sent on a condition."),
		num("tcp_keepalive_idle", "TCP Keepalive Idle", 1, 65535, "", "off", "Seconds with no traffic before TCP sends a probe to the neighbor.").by(func(s Set, _ namer) []string {
			if !s.Has("tcp_keepalive_idle") {
				return nil
			}
			return []string{words("bgp tcp-keepalive", numbered(s, "tcp_keepalive_idle"), numbered(s, "tcp_keepalive_interval"), numbered(s, "tcp_keepalive_probes"))}
		}),
		num("tcp_keepalive_interval", "TCP Keepalive Interval", 1, 65535, "", "", "Seconds.").when("tcp_keepalive_idle"),
		num("tcp_keepalive_probes", "TCP Keepalive Probes", 1, 30, "", "", "The number of probes with no answer, after which the session is closed.").when("tcp_keepalive_idle"),
	)
	check(ScopeInstance, func(s Set) string {
		if s.Has("tcp_keepalive_idle") && !(s.Has("tcp_keepalive_interval") && s.Has("tcp_keepalive_probes")) {
			return "TCP keepalive: set the idle time, the time between probes and the number of probes together"
		}
		return ""
	})
	add(ScopeInstance, "restart", "Additional Settings",
		num("rib_stale_time", "RIB Stale Time", 1, 3600, "bgp graceful-restart rib-stale-time %d", "500", "Seconds."),
		num("select_defer_time", "Selection Deferral Time", 0, 3600, "bgp graceful-restart select-defer-time %d", "360", "Seconds."),
		tri("graceful_restart_notification", "Graceful Restart Notification Support (RFC 8538)", "bgp graceful-restart notification", ""),
		yes("preserve_fw_state", "Preserve Forwarding State", "bgp graceful-restart preserve-fw-state", ""),
		num("llgr_stale_time", "Long-Lived Graceful Restart Stale Time", 1, 16777215, "bgp long-lived-graceful-restart stale-time %d", "off", "The number of seconds that stale routes are kept after the end of the restart time."),
		tri("hard_administrative_reset", "Hard Administrative Reset", "bgp hard-administrative-reset", ""),
		yes("graceful_shutdown", "Graceful Shutdown", "bgp graceful-shutdown", "Sends the GRACEFUL_SHUTDOWN community to all neighbors (RFC 8326). Use it before maintenance."),
	)
	add(ScopeInstance, "bestpath", "Best Path Options",
		pick("multipath_relax", "AS-Path Multipath Relax", []Choice{{"on", "Enabled"}, {"as-set", "Enabled, generate AS_SET"}, {"no-as-set", "Enabled, no AS_SET"}, {"off", "Disabled"}},
			"", "Paths with different AS paths of the same length can be multipath candidates. If not set: enabled when Maximum Paths is more than 1.").by(func(s Set, _ namer) []string {
			switch s.Str("multipath_relax") {
			case "on":
				return []string{"bgp bestpath as-path multipath-relax"}
			case "as-set", "no-as-set":
				return []string{"bgp bestpath as-path multipath-relax " + s.Str("multipath_relax")}
			}
			return nil
		}),
		yes("bestpath_as_path_ignore", "Ignore AS-Path Length", "bgp bestpath as-path ignore", ""),
		yes("bestpath_as_path_confed", "Include Confederation AS-Path Length", "bgp bestpath as-path confed", ""),
		yes("bestpath_peer_type_multipath_relax", "Peer-Type Multipath Relax", "bgp bestpath peer-type multipath-relax", ""),
		yes("bestpath_compare_routerid", "Compare Router ID", "bgp bestpath compare-routerid", ""),
		yes("bestpath_med_missing_as_worst", "MED Missing as Worst", "", "").by(func(s Set, _ namer) []string {
			if l := words(flag(s, "bestpath_med_confed", "confed"), flag(s, "bestpath_med_missing_as_worst", "missing-as-worst")); l != "" {
				return []string{"bgp bestpath med " + l}
			}
			return nil
		}),
		yes("bestpath_med_confed", "Compare MED Within Confederation", "", ""),
		pick("bestpath_bandwidth", "Link Bandwidth", []Choice{{"ignore", "Ignore"}, {"skip-missing", "Skip missing"}, {"default-weight-for-missing", "Default weight for missing"}}, "bgp bestpath bandwidth %s", ""),
		tri("bestpath_aigp", "AIGP in Best Path", "bgp bestpath aigp", ""),
	)
	add(ScopeInstance, "bestpath", "Max-MED",
		yes("max_med_administrative", "Max-MED Administrative", "", "Advertises all routes with the maximum MED, to move traffic away from this gateway. Use it before maintenance.").by(func(s Set, _ namer) []string {
			if !s.Bool("max_med_administrative") {
				return nil
			}
			return []string{words("bgp max-med administrative", numbered(s, "max_med_administrative_value"))}
		}),
		num("max_med_administrative_value", "Max-MED Value", 0, 4294967295, "", "4294967294", "").when("max_med_administrative"),
		num("max_med_on_startup", "Max-MED on Startup", 5, 86400, "", "off", "Seconds.").by(func(s Set, _ namer) []string {
			if !s.Has("max_med_on_startup") {
				return nil
			}
			return []string{words("bgp max-med on-startup", numbered(s, "max_med_on_startup"), numbered(s, "max_med_on_startup_value"))}
		}),
		num("max_med_on_startup_value", "Max-MED on Startup Value", 0, 4294967295, "", "4294967294", "").when("max_med_on_startup"),
	)
	add(ScopeInstance, "reflection", "",
		text("cluster_id", "Cluster ID", "bgp cluster-id %s", "the router ID", "Written like an IPv4 address, or a number."),
		tri("client_to_client_reflection", "Client-to-Client Reflection", "bgp client-to-client reflection", ""),
		yes("route_reflector_allow_outbound_policy", "Allow Outbound Policy on Reflected Routes", "bgp route-reflector allow-outbound-policy", ""),
	)
	add(ScopeInstance, "reflection", "Confederation",
		num("confederation_identifier", "Confederation Identifier", 1, 4294967295, "bgp confederation identifier %d", "none", "The AS number that the confederation shows to other ASes."),
		Opt{Key: "confederation_peers", Kind: List, Min: 1, Max: 4294967295, Label: "Confederation Peers", FRR: "bgp confederation peers %s", Hint: "The other member ASes of the confederation."}.when("confederation_identifier"),
	)
	add(ScopeInstance, "policy", "",
		yes("ebgp_requires_policy", "eBGP Requires Policy", "", "An eBGP neighbor without inbound and outbound policy exchanges no routes (RFC 8212).").by(func(s Set, _ namer) []string {
			if s.Bool("ebgp_requires_policy") {
				return []string{"bgp ebgp-requires-policy"}
			}
			return []string{"no bgp ebgp-requires-policy"}
		}),
		tri("enforce_first_as", "Enforce First AS", "bgp enforce-first-as", ""),
		tri("reject_as_sets", "Reject AS_SET", "bgp reject-as-sets", ""),
		tri("network_import_check", "Network Import Check", "bgp network import-check", ""),
		tri("suppress_duplicates", "Suppress Duplicate Updates", "bgp suppress-duplicates", ""),
		tri("fast_external_failover", "Fast External Failover", "bgp fast-external-failover", ""),
		yes("fast_convergence", "Fast Convergence", "bgp fast-convergence", ""),
		yes("disable_ebgp_connected_route_check", "Disable eBGP Connected Route Check", "bgp disable-ebgp-connected-route-check", "For eBGP neighbors that peer on loopback addresses without multihop."),
		yes("allow_martian_nexthop", "Allow Martian Next Hop", "bgp allow-martian-nexthop", ""),
		yes("suppress_fib_pending", "Suppress FIB Pending", "bgp suppress-fib-pending", ""),
	)
	add(ScopeInstance, "advanced", "",
		num("read_quanta", "Read Quanta", 1, 10, "read-quanta %d", "10", ""),
		num("write_quanta", "Write Quanta", 1, 64, "write-quanta %d", "64", ""),
		num("subgroup_pkt_queue_max", "Subgroup Packet Queue Maximum", 20, 100, "bgp default subgroup-pkt-queue-max %d", "40", "The number of packets in the queue of each update subgroup."),
	)

	// ---- The instance, per family ----------------------------------------
	add(ScopeInstanceAF, "bestpath", "Multipath",
		num("maximum_paths", "Maximum Paths (eBGP)", 1, 256, "maximum-paths %d", "as set for both families", ""),
		num("maximum_paths_ibgp", "Maximum Paths (iBGP)", 1, 256, "", "1", "").by(func(s Set, _ namer) []string {
			if !s.Has("maximum_paths_ibgp") {
				return nil
			}
			return []string{words("maximum-paths ibgp", numbered(s, "maximum_paths_ibgp"), flag(s, "maximum_paths_ibgp_equal_cluster_length", "equal-cluster-length"))}
		}),
		yes("maximum_paths_ibgp_equal_cluster_length", "Equal Cluster Length", "", "").when("maximum_paths_ibgp"),
	)
	add(ScopeInstanceAF, "bestpath", "Administrative Distance",
		num("distance_external", "External (eBGP)", 1, 255, "", "20", "").by(func(s Set, _ namer) []string {
			if !s.Has("distance_external") {
				return nil
			}
			return []string{words("distance bgp", numbered(s, "distance_external"), numbered(s, "distance_internal"), numbered(s, "distance_local"))}
		}),
		num("distance_internal", "Internal (iBGP)", 1, 255, "", "200", ""),
		num("distance_local", "Local", 1, 255, "", "200", ""),
	)
	check(ScopeInstanceAF, func(s Set) string {
		if s.Has("distance_external") != s.Has("distance_internal") || s.Has("distance_external") != s.Has("distance_local") {
			return "administrative distance: give all three values, or none"
		}
		return ""
	})
	add(ScopeInstanceAF, "dampening", "", dampeningOpts("bgp dampening", 50000)...)
	check(ScopeInstanceAF, dampeningCheck)
	// No import of another Virtual Router's routes (D257): Virtual Routers
	// are kept apart, and nothing carries a route from one into another.
	add(ScopeInstanceAF, "advanced", "Table Map",
		ref("table_map", "Table Map", RefRouteMap, "table-map %s", "none", ""),
	)

	// ---- A neighbor or a peer group: the session --------------------------
	add(ScopePeer, "general", "Neighbor Options",
		pick("remote_as_type", "Remote AS Type", []Choice{{"internal", "Internal (iBGP)"}, {"external", "External (eBGP)"}, {"auto", "Auto"}}, "", "In place of a Remote AS number."),
		// On the pages, the profile is a choice of the one field BFD (D393).
		ref("bfd_profile", "BFD Profile", RefBFD, "bfd profile %s", "default timers", "").hidden(),
		yes("bfd_check_control_plane_failure", "BFD Check Control Plane Failure", "bfd check-control-plane-failure", "With graceful restart, the gateway keeps the routes when only BGP restarts on the neighbor."),
		pick("local_role", "Local Role", []Choice{{"provider", "Provider"}, {"customer", "Customer"}, {"peer", "Peer"}, {"rs-server", "Route server"}, {"rs-client", "Route Server Client"}},
			"", "The BGP role of this gateway toward the neighbor. It prevents route leaks (RFC 9234).").by(func(s Set, _ namer) []string {
			if !s.Has("local_role") {
				return nil
			}
			return []string{words("local-role", s.Str("local_role"), flag(s, "local_role_strict", "strict-mode"))}
		}),
		yes("local_role_strict", "Strict Mode", "", "").when("local_role"),
		// Not offered on the pages (D258).
		text("shutdown_message", "Shutdown Message", "", "", "Sent in the Cease notification.").hidden(),
		num("shutdown_rtt", "Shutdown on RTT", 1, 65535, "", "never", "Milliseconds. If the round-trip time is more than this value, the session is shut down.").by(func(s Set, _ namer) []string {
			if !s.Has("shutdown_rtt") {
				return nil
			}
			return []string{words("shutdown rtt", numbered(s, "shutdown_rtt"), prefixed("count", numbered(s, "shutdown_rtt_count")))}
		}).hidden(),
		num("shutdown_rtt_count", "RTT Keepalive Count", 1, 255, "", "1", "").when("shutdown_rtt").hidden(),
		yes("graceful_shutdown", "Graceful Shutdown", "graceful-shutdown", "Sends the GRACEFUL_SHUTDOWN community to this neighbor (RFC 8326). Use it before maintenance."),
		yes("solo", "Solo", "solo", "").hidden(),
	)
	add(ScopePeer, "session", "Additional Settings",
		text("update_source_address", "Update Source Address", "update-source %s", "", "An address of this gateway, in place of an interface."),
		num("port", "Remote Port", 0, 65535, "port %d", "179", ""),
		num("ttl_security_hops", "TTL Security Hops (GTSM)", 1, 254, "ttl-security hops %d", "off", "The maximum number of hops to the neighbor (RFC 5082). Do not use it with eBGP Multihop."),
		pick("connected_check", "Connected Check", []Choice{{"disable-connected-check", "Disable connected check"}, {"enforce-multihop", "Enforce multihop"}}, "%s", ""),
		num("tcp_mss", "TCP MSS", 1, 65535, "tcp-mss %d", "automatic", "Bytes."),
		yes("local_as_no_prepend", "Local AS: No Prepend", "", "Used with Local AS: the Local AS is not prepended to received routes."),
		yes("local_as_replace_as", "Local AS: Replace AS", "", "").when("local_as_no_prepend"),
		yes("local_as_dual_as", "Local AS: Dual AS", "", "").when("local_as_replace_as"),
		tri("enforce_first_as", "Enforce First AS", "enforce-first-as", ""),
		yes("sender_as_path_loop_detection", "Sender AS-Path Loop Detection", "sender-as-path-loop-detection", ""),
		yes("oad", "One Administrative Domain (OAD)", "oad", "An eBGP neighbor under the same administration: LOCAL_PREF is kept."),
	)
	add(ScopePeer, "timers", "Additional Timers",
		num("delay_open", "Delay Open Timer", 1, 240, "timers delayopen %d", "0", "Seconds."),
	)
	add(ScopePeer, "capabilities", "",
		yes("capability_dynamic", "Dynamic Capability", "capability dynamic", "Capabilities can change without a new session."),
		yes("capability_extended_nexthop", "Extended Next Hop (RFC 8950)", "capability extended-nexthop", ""),
		tri("capability_fqdn", "FQDN Capability", "capability fqdn", ""),
		tri("capability_software_version", "Software Version Capability", "capability software-version", ""),
		tri("extended_optional_parameters", "Extended Optional Parameters", "extended-optional-parameters", ""),
		yes("dont_capability_negotiate", "Disable Capability Negotiation", "dont-capability-negotiate", "For a very old neighbor."),
		yes("override_capability", "Override Capability", "override-capability", ""),
		yes("strict_capability_match", "Strict Capability Match", "strict-capability-match", ""),
	)
	check(ScopePeer, func(s Set) string {
		if s.Bool("override_capability") && s.Bool("strict_capability_match") {
			return "do not use Override Capability and Strict Capability Match together"
		}
		return ""
	})
	add(ScopePeer, "capabilities", "Attributes",
		tri("aigp", "AIGP", "aigp", ""),
		yes("extended_link_bandwidth", "Extended Link Bandwidth", "extended-link-bandwidth", ""),
		yes("disable_link_bw_encoding_ieee", "Disable IEEE Link Bandwidth Encoding", "disable-link-bw-encoding-ieee", ""),
		Opt{Key: "path_attribute_discard", Kind: List, Min: 1, Max: 255, Label: "Path Attribute Discard", FRR: "path-attribute discard %s", Hint: "Attribute type numbers."},
		Opt{Key: "path_attribute_treat_as_withdraw", Kind: List, Min: 1, Max: 255, Label: "Path Attribute Treat-as-Withdraw", FRR: "path-attribute treat-as-withdraw %s", Hint: "Attribute type numbers."},
	)

	// ---- A neighbor or a peer group, per family ---------------------------
	add(ScopePeerAF, "activate", "",
		yes("activate", "Activate", "activate", ""),
	)
	add(ScopePeerAF, "family", "Inbound",
		ref("route_map_in", "Inbound Route Map", RefRouteMap, "route-map %s in", "all are accepted", ""),
		ref("prefix_list_in", "Inbound Prefix List", RefPrefixList, "prefix-list %s in", "none", ""),
		num("max_prefix", "Maximum Prefixes", 1, 4294967295, "", "no limit", "").by(func(s Set, _ namer) []string {
			if !s.Has("max_prefix") {
				return nil
			}
			action := s.Str("max_prefix_action")
			if action == "restart" {
				action = words("restart", numbered(s, "max_prefix_restart"))
			}
			return []string{words("maximum-prefix", numbered(s, "max_prefix"), numbered(s, "max_prefix_threshold"), action, flag(s, "max_prefix_force", "force"))}
		}),
		num("max_prefix_threshold", "Warning Threshold", 1, 100, "", "75", "Percent of the limit.").when("max_prefix"),
		pick("max_prefix_action", "Action on Exceed", []Choice{{"warning-only", "Warning only"}, {"restart", "Restart after interval"}}, "", "If not set: the session stops and stays down.").when("max_prefix"),
		num("max_prefix_restart", "Restart Interval", 1, 65535, "", "", "Minutes.").when("max_prefix_action"),
		yes("max_prefix_force", "Force: count filtered routes too", "", "").when("max_prefix"),
		yes("soft_reconfiguration_inbound", "Soft Reconfiguration Inbound", "soft-reconfiguration inbound", "Keeps the received routes before the policy is applied (Adj-RIB-In). It is always on with an inbound route map."),
		num("weight", "Weight", 0, 65535, "weight %d", "none", "The higher weight is preferred. It is used only on this gateway."),
		num("allow_as_in", "Allow AS In", 1, 10, "", "never", "Accepts routes that have the local AS in the AS path, up to this number of times.").by(func(s Set, _ namer) []string {
			switch {
			case s.Bool("allow_as_in_origin"):
				return []string{"allowas-in origin"}
			case s.Has("allow_as_in"):
				return []string{"allowas-in " + numbered(s, "allow_as_in")}
			}
			return nil
		}),
		yes("allow_as_in_origin", "Allow AS In: Origin Only", "", ""),
	)
	check(ScopePeerAF, func(s Set) string {
		switch {
		case s.Str("max_prefix_action") == "restart" && !s.Has("max_prefix_restart"):
			return "Maximum Prefixes: set the Restart Interval, the number of minutes before the session opens again"
		case s.Has("max_prefix_restart") && s.Str("max_prefix_action") != "restart":
			return "Maximum Prefixes: set the Restart Interval only with the action Restart after interval"
		case s.Bool("allow_as_in_origin") && s.Has("allow_as_in"):
			return "the local AS in received routes: set Allow AS In or Allow AS In: Origin Only, not both"
		}
		return ""
	})
	add(ScopePeerAF, "family", "Outbound",
		ref("route_map_out", "Outbound Route Map", RefRouteMap, "route-map %s out", "all are sent", ""),
		ref("prefix_list_out", "Outbound Prefix List", RefPrefixList, "prefix-list %s out", "none", ""),
		ref("unsuppress_map", "Unsuppress Map", RefRouteMap, "unsuppress-map %s", "none", "Advertises routes that an aggregate suppresses."),
		num("max_prefix_out", "Maximum Prefixes Out", 1, 4294967295, "maximum-prefix-out %d", "no limit", ""),
		yes("default_originate", "Default Originate", "", "").by(func(s Set, name namer) []string {
			if !s.Bool("default_originate") {
				return nil
			}
			m := s.Str("default_originate_route_map")
			if m != "" {
				m = "route-map " + name(RefRouteMap, m)
			}
			return []string{words("default-originate", m)}
		}),
		ref("default_originate_route_map", "Default Originate Route Map", RefRouteMap, "", "always", "").when("default_originate"),
		pick("next_hop_self", "Next Hop Self", []Choice{{"on", "Enabled"}, {"force", "Force: also for reflected routes"}}, "", "If not set: the protocol default.").by(func(s Set, _ namer) []string {
			switch s.Str("next_hop_self") {
			case "on":
				return []string{"next-hop-self"}
			case "force":
				return []string{"next-hop-self force"}
			}
			return nil
		}),
		pick("remove_private_as", "Remove Private AS", []Choice{{"on", "Enabled"}, {"all", "All"}, {"replace-as", "Replace AS"}, {"all-replace-as", "All, replace AS"}},
			"", "").by(func(s Set, _ namer) []string {
			switch s.Str("remove_private_as") {
			case "on":
				return []string{"remove-private-AS"}
			case "all":
				return []string{"remove-private-AS all"}
			case "replace-as":
				return []string{"remove-private-AS replace-AS"}
			case "all-replace-as":
				return []string{"remove-private-AS all replace-AS"}
			}
			return nil
		}),
		yes("as_override", "AS Override", "as-override", "Replaces the AS of the neighbor in the AS path with the local AS."),
		yes("attribute_unchanged_as_path", "Attribute Unchanged: AS Path", "", "").by(func(s Set, _ namer) []string {
			if l := words(flag(s, "attribute_unchanged_as_path", "as-path"), flag(s, "attribute_unchanged_next_hop", "next-hop"), flag(s, "attribute_unchanged_med", "med")); l != "" {
				return []string{"attribute-unchanged " + l}
			}
			return nil
		}),
		yes("attribute_unchanged_next_hop", "Attribute Unchanged: Next Hop", "", ""),
		yes("attribute_unchanged_med", "Attribute Unchanged: MED", "", ""),
		pick("send_community", "Send Community", []Choice{{"all", "All"}, {"both", "Both (standard and extended)"}, {"standard", "Standard"}, {"extended", "Extended"}, {"large", "Large"}, {"none", "None"}}, "", "If not set: all.").by(func(s Set, _ namer) []string {
			switch c := s.Str("send_community"); c {
			case "":
				return nil
			case "none":
				return []string{"no send-community all"}
			default:
				return []string{"send-community " + c}
			}
		}),
		text("soo", "Site of Origin (SoO)", "soo %s", "none", "Written as AS:number or address:number. Routes with this value are not sent back to the site."),
	)
	add(ScopePeerAF, "family", "Conditional Advertisement",
		ref("advertise_map", "Advertise Map", RefRouteMap, "", "none", "").by(func(s Set, name namer) []string {
			if !s.Has("advertise_map") {
				return nil
			}
			cond := "exist-map"
			if s.Str("advertise_condition") == "non-exist" {
				cond = "non-exist-map"
			}
			return []string{words("advertise-map", name(RefRouteMap, s.Str("advertise_map")), cond, name(RefRouteMap, s.Str("advertise_condition_map")))}
		}),
		pick("advertise_condition", "Condition", []Choice{{"exist", "Exist map"}, {"non-exist", "Non-exist map"}}, "", "").when("advertise_map"),
		ref("advertise_condition_map", "Condition Map", RefRouteMap, "", "", "").when("advertise_map"),
	)
	check(ScopePeerAF, func(s Set) string {
		if s.Has("advertise_map") && !(s.Has("advertise_condition") && s.Has("advertise_condition_map")) {
			return "conditional advertisement: set the routes to send, the condition and its route map together"
		}
		return ""
	})
	add(ScopePeerAF, "family", "Route Reflector and Route Server",
		yes("route_reflector_client", "Route Reflector Client", "route-reflector-client", "iBGP routes are reflected to this neighbor."),
		yes("route_server_client", "Route Server Client", "route-server-client", "Routes are sent to this neighbor with no changes to their attributes."),
	)
	add(ScopePeerAF, "family", "Add-Path and ORF",
		pick("addpath_tx", "Add-Path Transmit", []Choice{{"all-paths", "All paths"}, {"bestpath-per-AS", "Best path per AS"}, {"best-selected", "Best selected"}}, "", "If not set: only the best path.").by(func(s Set, _ namer) []string {
			switch c := s.Str("addpath_tx"); c {
			case "all-paths":
				return []string{"addpath-tx-all-paths"}
			case "bestpath-per-AS":
				return []string{"addpath-tx-bestpath-per-AS"}
			case "best-selected":
				return []string{words("addpath-tx-best-selected", numbered(s, "addpath_tx_best_selected"))}
			}
			return nil
		}),
		num("addpath_tx_best_selected", "Best Selected Count", 1, 6, "", "", "").when("addpath_tx"),
		num("addpath_rx_paths_limit", "Add-Path Receive Limit", 1, 65535, "addpath-rx-paths-limit %d", "no limit", ""),
		yes("disable_addpath_rx", "Disable Add-Path Receive", "disable-addpath-rx", ""),
		pick("capability_orf_prefix_list", "ORF Prefix List Capability", []Choice{{"both", "Send and receive"}, {"send", "Send"}, {"receive", "Receive"}}, "capability orf prefix-list %s", ""),
	)
	check(ScopePeerAF, func(s Set) string {
		if (s.Str("addpath_tx") == "best-selected") != s.Has("addpath_tx_best_selected") {
			return "Add-Path Transmit: Best selected must have a Best Selected Count, and the count is used only with Best selected"
		}
		return ""
	})
	add(ScopePeerAF, "family", "Dampening", dampeningOpts("dampening", 20000)...)
	check(ScopePeerAF, dampeningCheck)

	// ---- A BFD profile -----------------------------------------------------
	add(ScopeBFD, "", "Timers",
		num("detect_multiplier", "Detect Multiplier", 2, 255, "detect-multiplier %d", "3", "The number of missed packets after which the path is declared down. The detection time is this number times the interval."),
		num("receive_interval", "Receive Interval", 10, 60000, "receive-interval %d", "300", "Milliseconds. The minimum time between packets that this gateway accepts."),
		num("transmit_interval", "Transmit Interval", 10, 60000, "transmit-interval %d", "300", "Milliseconds. The minimum time between packets that this gateway sends. The session uses the higher of this value and the receive interval of the neighbor."),
	)
	add(ScopeBFD, "", "Echo Mode",
		yes("echo_mode", "Echo Mode", "echo-mode", "The neighbor sends the packets back, so that only forwarding is tested. Only for a single hop."),
		num("echo_transmit_interval", "Echo Transmit Interval", 10, 60000, "echo transmit-interval %d", "50", "Milliseconds.").when("echo_mode"),
		num("echo_receive_interval", "Echo Receive Interval", 10, 60000, "echo receive-interval %d", "50", "Milliseconds.").when("echo_mode"),
	)
	add(ScopeBFD, "", "Session",
		yes("passive_mode", "Passive Mode", "passive-mode", "Waits for the neighbor to send first."),
		num("minimum_ttl", "Minimum TTL", 1, 254, "minimum-ttl %d", "254", "Only for multihop sessions: packets with a lower TTL are dropped."),
	)

	// ---- An announced network, an aggregate --------------------------------
	add(ScopeNetwork, "", "Settings",
		ref("route_map", "Route map", RefRouteMap, "", "none", "Sets attributes of the announced route."),
		yes("backdoor", "Backdoor", "", "The network is not announced. The gateway prefers the route from its own routing protocol to the route for the same network from a different AS."),
	)
	add(ScopeAggregate, "", "Settings",
		yes("summary_only", "Summary Only", "", "More specific routes are suppressed."),
		yes("as_set", "AS Set", "", "The aggregate has an AS_SET of the contributing routes."),
		yes("matching_med_only", "Matching MED Only", "", ""),
		pick("origin", "Origin", []Choice{{"igp", "IGP"}, {"egp", "EGP"}, {"incomplete", "Incomplete"}}, "", ""),
		ref("route_map", "Route map", RefRouteMap, "", "none", "Attribute map: sets attributes of the aggregate."),
		ref("suppress_map", "Suppress Map", RefRouteMap, "", "none", "Suppresses only the routes that it matches. Do not use it with Summary Only."),
	)
	check(ScopeAggregate, func(s Set) string {
		if s.Bool("summary_only") && s.Has("suppress_map") {
			return "announce only the aggregate (Summary Only), or suppress the networks of a route map (Suppress Map), not both"
		}
		return ""
	})
}

func prefixed(word, value string) string {
	if value == "" {
		return ""
	}
	return word + " " + value
}

// NetworkLine returns what follows "network <prefix>". Only an IPv4
// network can be a backdoor.
func NetworkLine(s Set, name namer, v4 bool) string {
	m := s.Str("route_map")
	if m != "" {
		m = "route-map " + name(RefRouteMap, m)
	}
	if !v4 {
		return m
	}
	return words(m, flag(s, "backdoor", "backdoor"))
}

// PeerLine is a line of Render for a neighbor or a peer group, with its
// name where the routing daemon wants it.
func PeerLine(id, line string) string {
	if rest, ok := strings.CutPrefix(line, "no "); ok {
		return "no neighbor " + id + " " + rest
	}
	return "neighbor " + id + " " + line
}

// AggregateLine returns what follows "aggregate-address <prefix>".
func AggregateLine(s Set, name namer) string {
	return words(flag(s, "as_set", "as-set"), flag(s, "summary_only", "summary-only"),
		prefixed("route-map", mapped(s, "route_map", name)), prefixed("origin", s.Str("origin")),
		flag(s, "matching_med_only", "matching-MED-only"), prefixed("suppress-map", mapped(s, "suppress_map", name)))
}

func mapped(s Set, key string, name namer) string {
	if v := s.Str(key); v != "" {
		return name(RefRouteMap, v)
	}
	return ""
}
