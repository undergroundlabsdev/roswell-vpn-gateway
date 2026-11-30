// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package lldprender writes the LLDP daemon's settings (D247).
package lldprender

import (
	"fmt"
	"sort"
	"strings"

	"roswell-vpn-gateway/internal/config"
)

// Port is an Ethernet interface the daemon works on: its device, and the
// label it carries.
type Port struct{ Device, Label string }

// Render returns the file, and false when LLDP does not run or there is
// no interface for it. The gateway listens on every port given and sends
// only on those the configuration names.
func Render(c *config.Config, ports []Port) (string, bool) {
	if !c.LLDP.On() || len(ports) == 0 {
		return "", false
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].Device < ports[j].Device })
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Written by the Roswell VPN Gateway from its configuration. Do not edit:")
	w("# it is written again at the next commit.")
	// What the gateway says of itself where it sends: its name and what it
	// is. Not the operating system and kernel, and no management address.
	w("configure system description \"Roswell VPN Gateway\"")
	w("configure system platform \"Roswell VPN Gateway\"")
	w("configure system ip management pattern !*")
	w("unconfigure lldp management-addresses-advertisements")
	var names []string
	for _, p := range ports {
		names = append(names, p.Device)
	}
	// Only these: not the tunnels, and not the devices of the routing instances.
	w("configure system interface pattern %s", strings.Join(names, ","))
	for _, p := range ports {
		status := "rx-only"
		if c.LLDP.Sends(p.Label) {
			status = "rx-and-tx"
		}
		w("configure ports %s lldp status %s", p.Device, status)
	}
	return b.String(), true
}
