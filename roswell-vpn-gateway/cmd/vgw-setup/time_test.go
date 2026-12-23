// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"testing"

	"roswell-vpn-gateway/internal/setup"
)

// The summary says which time servers the gateway uses (D372).
func TestTimeSummary(t *testing.T) {
	for a, want := range map[*setup.Answers]string{
		{}:                        "ntp.org (pool.ntp.org)",
		{TimeMode: setup.TimeOff}: "off. The gateway uses no time server",
		{TimeMode: setup.TimeServers, Servers: []string{"ntp.example.com", "192.0.2.123"}}: "ntp.example.com, 192.0.2.123",
	} {
		if got := timeSummary(*a); got != want {
			t.Errorf("%+v: %q, want %q", *a, got, want)
		}
	}
}
