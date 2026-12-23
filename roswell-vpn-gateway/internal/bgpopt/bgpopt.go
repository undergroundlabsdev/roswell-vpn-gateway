// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package bgpopt holds the settings of BGP beyond the essentials (D208):
// timers, graceful restart, the choice of the best path, and what is done
// to the routes of one neighbor. They are the same values in the
// configuration file, in the API and on the pages, so they are written
// once here. A zero value is always "as the routing daemon has it".
package bgpopt

import "fmt"

// Graceful restart: what a BGP speaker does for a neighbor that restarts.
const (
	GRDefault = ""       // help a restarting neighbor; do not ask for help
	GRFull    = "full"   // help, and ask the neighbors to keep this gateway's routes while it restarts
	GRHelper  = "helper" // a neighbor only: help it, whatever the instance does
	GROff     = "off"    // neither
)

// Instance is what is set for a whole BGP instance.
type Instance struct {
	// Keepalive and Hold are the timers of every neighbor that has none of
	// its own, in seconds; both or neither.
	Keepalive int `yaml:"keepalive,omitempty" json:"keepalive"`
	Hold      int `yaml:"hold,omitempty" json:"hold"`
	// GracefulRestart: "", "full" or "off". RestartTime is how long the
	// neighbors are asked to wait for this gateway, StalePathTime how long
	// this gateway keeps a restarting neighbor's routes; seconds.
	GracefulRestart string `yaml:"graceful_restart,omitempty" json:"graceful_restart"`
	RestartTime     int    `yaml:"restart_time,omitempty" json:"restart_time"`
	StalePathTime   int    `yaml:"stale_path_time,omitempty" json:"stale_path_time"`
	// MaxPaths is how many equal routes to one network are used at once
	// (two tunnels to one site share the traffic); 0 or 1: one.
	MaxPaths int `yaml:"max_paths,omitempty" json:"max_paths"`
	// LocalPreference is given to routes that have none; 0: 100.
	LocalPreference int `yaml:"local_preference,omitempty" json:"local_preference"`
	// AlwaysCompareMED compares the metric of routes from different
	// neighbor ASes; DeterministicMED makes the choice the same whatever
	// order the routes came in.
	AlwaysCompareMED bool `yaml:"always_compare_med,omitempty" json:"always_compare_med"`
	DeterministicMED bool `yaml:"deterministic_med,omitempty" json:"deterministic_med"`
}

// Neighbor is what is set for one neighbor.
type Neighbor struct {
	// ConnectRetry is the wait between attempts to reach the neighbor;
	// AdvertisementInterval the least time between two updates to it.
	ConnectRetry          int `yaml:"connect_retry,omitempty" json:"connect_retry"`
	AdvertisementInterval int `yaml:"advertisement_interval,omitempty" json:"advertisement_interval"`
	// Passive: wait for the neighbor to connect; never connect to it.
	Passive bool `yaml:"passive,omitempty" json:"passive"`
	// GracefulRestart for this neighbor: "", "full", "helper" or "off".
	GracefulRestart string `yaml:"graceful_restart,omitempty" json:"graceful_restart"`
	// LocalAS is the AS number this gateway shows this neighbor in place
	// of its own; 0: its own.
	LocalAS uint32 `yaml:"local_as,omitempty" json:"local_as"`
}

func timers(keepalive, hold int) string {
	switch {
	case (keepalive == 0) != (hold == 0):
		return "set the keepalive and the hold time together, or set neither of them"
	case hold != 0 && (keepalive < 1 || hold < 3 || hold > 65535 || keepalive*3 > hold):
		return "the hold time must be 3 to 65535 seconds and at least three times the keepalive"
	}
	return ""
}

// Check returns what is wrong with the settings of an instance, in words.
func (o Instance) Check() []string {
	var out []string
	if msg := timers(o.Keepalive, o.Hold); msg != "" {
		out = append(out, msg)
	}
	if o.GracefulRestart != GRDefault && o.GracefulRestart != GRFull && o.GracefulRestart != GROff {
		out = append(out, fmt.Sprintf("graceful restart %q is not correct. Use one of these values: (default), full, off", o.GracefulRestart))
	}
	if o.RestartTime < 0 || o.RestartTime > 4095 {
		out = append(out, "the restart time must be 1 to 4095 seconds")
	}
	if o.StalePathTime < 0 || o.StalePathTime > 4095 {
		out = append(out, "the stale path time must be 1 to 4095 seconds")
	}
	if o.GracefulRestart == GROff && (o.RestartTime != 0 || o.StalePathTime != 0) {
		out = append(out, "graceful restart is off. Do not set its times")
	}
	if o.MaxPaths < 0 || o.MaxPaths > 64 {
		out = append(out, "the number of equal routes used at the same time must be 1 to 64")
	}
	if o.LocalPreference < 0 {
		out = append(out, "the local preference cannot be negative")
	}
	return out
}

// Check returns what is wrong with the settings of a neighbor, in words.
func (o Neighbor) Check() []string {
	var out []string
	if o.ConnectRetry < 0 || o.ConnectRetry > 65535 {
		out = append(out, "the time between two tries to connect must be 1 to 65535 seconds")
	}
	if o.AdvertisementInterval < 0 || o.AdvertisementInterval > 600 {
		out = append(out, "the time between updates must be 0 to 600 seconds")
	}
	switch o.GracefulRestart {
	case GRDefault, GRFull, GRHelper, GROff:
	default:
		out = append(out, fmt.Sprintf("graceful restart %q is not correct. Use one of these values: (as the instance), full, helper, off", o.GracefulRestart))
	}
	return out
}
