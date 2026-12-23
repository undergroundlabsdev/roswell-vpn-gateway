// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

// LLDP is the Link Layer Discovery Protocol on the gateway's Ethernet
// interfaces (D247). Enabled, the gateway listens on every interface that
// carries a label, so that the admin sees which switch and port each one
// is plugged into. It says who it is only on the interfaces named in
// Transmit: what a gateway announces of itself is nobody's business on
// an Outside network unless the admin decides so.
type LLDP struct {
	Enabled bool `yaml:"enabled,omitempty"`
	// Transmit are the labels of the interfaces the gateway also sends on:
	// Mgmt, Mgmt-02, …, OUT-0001, IN-0001, …
	Transmit []string `yaml:"transmit,omitempty"`
}

// On reports whether LLDP runs.
func (l *LLDP) On() bool { return l != nil && l.Enabled }

// Sends reports whether the gateway sends on the interface with the label.
func (l *LLDP) Sends(label string) bool {
	if l == nil {
		return false
	}
	for _, t := range l.Transmit {
		if t == label {
			return true
		}
	}
	return false
}

func (c *Config) validateLLDP(ps *problems) {
	if c.LLDP == nil {
		return
	}
	known := map[string]bool{}
	for _, in := range c.Interfaces {
		// A VLAN is no cable: LLDP is of the Ethernet interface itself.
		if ref, ok := ParseInterface(in.Label); ok && ref.Parent() == in.Label {
			known[in.Label] = true
		}
	}
	seen := map[string]bool{}
	for _, t := range c.LLDP.Transmit {
		switch {
		case seen[t]:
			ps.add("LLDP", "%s is given two times", t)
		case t != "Mgmt" && !reMgmtPort.MatchString(t) && !known[t]:
			ps.add("LLDP", "%q is not a management interface or an Ethernet interface with a label", t)
		}
		seen[t] = true
	}
}
