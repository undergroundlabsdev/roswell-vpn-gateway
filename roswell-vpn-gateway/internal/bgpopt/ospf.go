// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package bgpopt

// The settings of OSPF (D225), in the same table as those of BGP. A line
// is that of OSPFv2 (in "router ospf", or "ip ospf" on an interface);
// .both() or .v6() gives the one of OSPFv3 ("router ospf6", "ipv6 ospf6").

func spf(s Set, _ namer) []string {
	if !s.Has("spf_delay") {
		return nil
	}
	return []string{words("timers throttle spf", numbered(s, "spf_delay"), numbered(s, "spf_initial_hold"), numbered(s, "spf_max_hold"))}
}

func defaultRoute(s Set, name namer) []string {
	if !s.Bool("default_originate") {
		return nil
	}
	return []string{words("default-information originate", flag(s, "default_originate_always", "always"), prefixed("metric", numbered(s, "default_originate_metric")),
		prefixed("metric-type", s.Str("default_originate_metric_type")), prefixed("route-map", mapped(s, "default_originate_route_map", name)))}
}

func ospfDistance(word string) func(Set, namer) []string {
	return func(s Set, _ namer) []string {
		if l := words(prefixed("intra-area", numbered(s, "distance_intra_area")), prefixed("inter-area", numbered(s, "distance_inter_area")), prefixed("external", numbered(s, "distance_external"))); l != "" {
			return []string{word + " " + l}
		}
		return nil
	}
}

func restart(s Set, _ namer) []string {
	if !s.Bool("graceful_restart") {
		return nil
	}
	return []string{words("graceful-restart", prefixed("grace-period", numbered(s, "graceful_restart_grace_period")))}
}

func adjacency(s Set, _ namer) []string {
	switch s.Str("log_adjacency_changes") {
	case "on":
		return []string{"log-adjacency-changes"}
	case "detail":
		return []string{"log-adjacency-changes detail"}
	}
	return nil
}

func init() {
	// ---- The instance ----------------------------------------------------
	one := Opt{}
	_ = one
	add(ScopeOSPF, "general", "Protocol",
		Opt{Key: "log_adjacency_changes", Kind: Enum, Label: "Log Adjacency Changes", Choices: []Choice{{"on", "Enabled"}, {"detail", "Detail"}}, Lines: adjacency, Lines6: adjacency},
		num("auto_cost_reference_bandwidth", "Auto-Cost Reference Bandwidth", 1, 4294967, "auto-cost reference-bandwidth %d", "100", "Mbit/s. The cost of an interface is this value divided by the speed of the interface.").both(),
		num("maximum_paths", "Maximum Paths (ECMP)", 1, 256, "maximum-paths %d", "64", "The number of equal-cost paths that share the traffic.").both(),
		pick("abr_type", "ABR Type", []Choice{{"cisco", "Cisco"}, {"ibm", "IBM"}, {"shortcut", "Shortcut"}, {"standard", "Standard"}}, "ospf abr-type %s", "How an area border router operates when it has no backbone link."),
		yes("rfc1583", "RFC 1583 Compatibility", "compatible rfc1583", "Selects external routes with the method of older routers."),
		num("default_metric", "Default Metric of Redistributed Routes", 0, 16777214, "default-metric %d", "20", ""),
		// OSPFv3 has no such line in the routing daemon: there, each
		// interface gets its own line (package frrrender, D393).
		yes("passive_default", "Passive by Default", "passive-interface default", "Each interface is passive if its own setting does not change this.").v6lines(func(Set, func(string, string) string) []string { return nil }),
		yes("opaque_lsa", "Opaque LSA Capability", "capability opaque", ""),
		yes("flood_reduction", "Flood Reduction", "flood-reduction", "Unchanged LSAs are not refreshed (RFC 4136)."),
	)
	add(ScopeOSPF, "general", "Default Route",
		Opt{Key: "default_originate", Kind: Bool, Label: "Default Information Originate", Hint: "Advertises a default route into OSPF.", Lines: defaultRoute, Lines6: defaultRoute},
		yes("default_originate_always", "Always", "", "Also when this gateway has no default route.").when("default_originate"),
		num("default_originate_metric", "Metric", 0, 16777214, "", "", "").when("default_originate"),
		pick("default_originate_metric_type", "Metric Type", []Choice{{"1", "Type 1 (E1)"}, {"2", "Type 2 (E2)"}}, "", "").when("default_originate"),
		ref("default_originate_route_map", "Route Map", RefRouteMap, "", "none", "").when("default_originate"),
	)
	add(ScopeOSPF, "general", "Administrative Distance",
		num("distance", "Distance", 1, 255, "distance %d", "110", "For every OSPF route.").both(),
		Opt{Key: "distance_intra_area", Kind: Int, Min: 1, Max: 255, Label: "Intra-Area", Empty: "110", Lines: ospfDistance("distance ospf"), Lines6: ospfDistance("distance ospf6")},
		num("distance_inter_area", "Inter-Area", 1, 255, "", "110", ""),
		num("distance_external", "External", 1, 255, "", "110", ""),
	)
	add(ScopeOSPF, "timers", "SPF Throttle",
		Opt{Key: "spf_delay", Kind: Int, Min: 0, Max: 600000, Label: "SPF Delay", Empty: "0", Hint: "Milliseconds from a change to the first SPF calculation.", Lines: spf, Lines6: spf},
		num("spf_initial_hold", "SPF Initial Hold Time", 0, 600000, "", "50", "Milliseconds between the first two calculations."),
		num("spf_max_hold", "SPF Maximum Hold Time", 0, 600000, "", "5000", "Milliseconds. The hold time doubles until it is this value."),
	)
	check(ScopeOSPF, func(s Set) string {
		if s.Has("spf_delay") != s.Has("spf_initial_hold") || s.Has("spf_delay") != s.Has("spf_max_hold") {
			return "SPF throttle: set the delay, the initial hold time and the maximum hold time together"
		}
		return ""
	})
	add(ScopeOSPF, "timers", "LSA Timers",
		num("lsa_min_arrival", "LSA Minimum Arrival", 0, 5000, "timers lsa min-arrival %d", "1000", "Milliseconds between accepted copies of one LSA.").both(),
		num("lsa_throttle", "LSA Throttle", 0, 5000, "timers throttle lsa all %d", "5000", "Milliseconds between originations of one LSA."),
		num("refresh_timer", "LSA Refresh Timer", 10, 1800, "refresh timer %d", "10", "Seconds."),
		num("aggregation_timer", "Summary Aggregation Timer", 5, 1800, "aggregation timer %d", "5", "Seconds before external summaries are recalculated.").both(),
	)
	add(ScopeOSPF, "restart", "Graceful Restart",
		Opt{Key: "graceful_restart", Kind: Bool, Label: "Graceful Restart", Hint: "When OSPF restarts on this gateway, the gateway asks its neighbors to continue to forward traffic (RFC 3623).", Lines: restart, Lines6: restart},
		num("graceful_restart_grace_period", "Grace Period", 1, 1800, "", "120", "Seconds.").when("graceful_restart"),
		yes("graceful_restart_helper", "Helper", "graceful-restart helper enable", "Continues to forward traffic for a neighbor that restarts.").both(),
		yes("graceful_restart_helper_planned_only", "Helper: Planned Restarts Only", "graceful-restart helper planned-only", "").both(),
		num("graceful_restart_helper_grace_time", "Helper: Longest Grace Period Accepted", 10, 1800, "graceful-restart helper supported-grace-time %d", "1800", "Seconds.").both(),
		tri("graceful_restart_helper_strict_lsa", "Helper: Strict LSA Checking", "graceful-restart helper strict-lsa-checking", "The help stops when the topology changes."),
		yes("graceful_restart_helper_lsa_check_disable", "Helper: Disable LSA Checking", "", "").v6("graceful-restart helper lsa-check-disable"),
	)
	add(ScopeOSPF, "restart", "Stub Router (Max-Metric)",
		yes("max_metric_administrative", "Max-Metric Administrative", "max-metric router-lsa administrative", "Advertises the maximum metric, so that other routers send traffic around this gateway. Use it before maintenance.").v6("stub-router administrative"),
		num("max_metric_on_startup", "Max-Metric on Startup", 5, 86400, "max-metric router-lsa on-startup %d", "off", "Seconds after a start."),
		num("max_metric_on_shutdown", "Max-Metric on Shutdown", 5, 100, "max-metric router-lsa on-shutdown %d", "off", "Seconds before OSPF stops."),
	)
	add(ScopeOSPF, "advanced", "",
		tri("proactive_arp", "Proactive ARP", "proactive-arp", ""),
		num("write_multiplier", "Write Multiplier", 1, 100, "ospf write-multiplier %d", "20", "The number of packets sent on each interface in one cycle."),
		tri("socket_per_interface", "Socket per Interface", "socket-per-interface", ""),
		tri("send_extra_data_zebra", "Send Extra Data to the Routing Table", "ospf send-extra-data zebra", "").v6("ospf6 send-extra-data zebra"),
	)

	// ---- An area ---------------------------------------------------------
	add(ScopeOSPFArea, "", "Area Options",
		num("default_cost", "Default Cost", 0, 16777215, "default-cost %d", "1", "The cost of the default route sent into a stub or NSSA area."),
		pick("authentication", "Authentication", []Choice{{"simple", "Simple password"}, {"message-digest", "Message digest"}}, "", "For each interface of the area that does not have its own authentication.").by(func(s Set, _ namer) []string {
			switch s.Str("authentication") {
			case "simple":
				return []string{"authentication"}
			case "message-digest":
				return []string{"authentication message-digest"}
			}
			return nil
		}),
		pick("shortcut", "Shortcut", []Choice{{"default", "Default"}, {"enable", "Enabled"}, {"disable", "Disabled"}}, "shortcut %s", "Used with ABR Type Shortcut."),
		yes("flood_reduction", "Flood Reduction", "flood-reduction", ""),
		ref("filter_list_in", "Inbound Filter (Prefix List)", RefPrefixList, "filter-list prefix %s in", "none", "Filters the summaries sent into this area.").both(),
		ref("filter_list_out", "Outbound Filter (Prefix List)", RefPrefixList, "filter-list prefix %s out", "none", "Filters the summaries sent out of this area.").both(),
	)
	add(ScopeOSPFArea, "", "NSSA Options",
		pick("nssa_translate", "Translator Role", []Choice{{"translate-candidate", "Candidate"}, {"translate-never", "Never"}, {"translate-always", "Always"}}, "", "Sets if this gateway translates the external routes of the area for the backbone."),
		yes("nssa_default_originate", "Default Information Originate", "", "Sends a default route into the NSSA."),
		yes("nssa_suppress_fa", "Suppress Forwarding Address", "", ""),
	)

	// ---- An interface ----------------------------------------------------
	add(ScopeOSPFIf, "general", "Interface Options",
		num("priority", "Router Priority", 0, 255, "priority %d", "1", "Used to elect the designated router. 0: this gateway is never the designated router.").both(),
		tri("mtu_ignore", "MTU Ignore", "mtu-ignore", "Default: on for a Tunnel Interface, off for other interfaces.").both(),
		yes("prefix_suppression", "Prefix Suppression", "prefix-suppression", "The network of the interface is not advertised (RFC 6860)."),
		tri("capability_opaque", "Opaque LSA Capability", "capability opaque", ""),
		// On the page, the profile is a choice of the one field BFD (D393).
		ref("bfd_profile", "BFD Profile", RefBFD, "bfd profile %s", "default timers", "").both().hidden(),
		ref("neighbor_filter", "Neighbor Filter (Prefix List)", RefPrefixList, "neighbor-filter %s", "none", "Only neighbors with an address in the prefix list are accepted."),
	)
	add(ScopeOSPFIf, "timers", "Additional Timers",
		num("retransmit_interval", "Retransmit Interval", 1, 65535, "retransmit-interval %d", "5", "Seconds.").both(),
		num("transmit_delay", "Transmit Delay", 1, 3600, "transmit-delay %d", "1", "Seconds.").both(),
		num("retransmit_window", "Retransmit Window", 20, 1000, "retransmit-window %d", "50", "Milliseconds."),
		num("dead_minimal_hello_multiplier", "Fast Hello Multiplier", 2, 20, "dead-interval minimal hello-multiplier %d", "off", "The number of hellos per second, with a dead interval of one second. This replaces the hello and dead intervals."),
		num("graceful_restart_hello_delay", "Graceful Restart Hello Delay", 1, 1800, "graceful-restart hello-delay %d", "10", "Seconds.").both(),
	)
	add(ScopeOSPFIf, "advanced", "OSPFv3",
		num("ifmtu", "Interface MTU", 1, 65535, "", "the interface's", "Bytes.").v6("ifmtu %d"),
		num("instance_id", "Instance ID", 0, 255, "", "0", "").v6("instance-id %d"),
		ref("advertise_prefix_list", "Advertise Prefix List", RefPrefixList, "", "all prefixes", "Only the prefixes of the interface that are in the prefix list are advertised.").v6("advertise prefix-list %s"),
	)
}
