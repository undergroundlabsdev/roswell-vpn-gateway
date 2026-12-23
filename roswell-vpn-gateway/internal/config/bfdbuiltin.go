// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import "roswell-vpn-gateway/internal/bgpopt"

// The BFD profiles that come with the product (D218): the default timers
// of other makes of router, as their documentation gives them (read
// 2026-11-15), so that a session to a peer of that make can be given the
// peer's own timers by name. A make that has no default interval (Cisco
// IOS and IOS XE, Juniper Junos) has no profile; Junos recommends the
// values of Standard.
var builtinBFD = []struct {
	name, comment string
	tx, rx, mult  int64
}{
	{"Standard", "300 ms x 3: FRR, Arista EOS, AWS Direct Connect, Azure ExpressRoute. Juniper recommends it", 300, 300, 3},
	{"Check-Point", "300 ms x 10: the default of Check Point Gaia", 300, 300, 10},
	{"Cisco-NX-OS", "50 ms x 3: the default of Cisco NX-OS, single hop", 50, 50, 3},
	{"Cisco-NX-OS-Multihop", "250 ms x 3: the default of Cisco NX-OS, multihop", 250, 250, 3},
	{"FortiGate", "250 ms x 3: the default of Fortinet FortiOS", 250, 250, 3},
	{"Google-Cloud", "1000 ms x 5: the default of Google Cloud Router", 1000, 1000, 5},
	{"Palo-Alto", "1000 ms x 3: the default profile of Palo Alto PAN-OS", 1000, 1000, 3},
}

// BuiltinBFDProfiles returns the built-in BFD profiles.
func BuiltinBFDProfiles() []BFDProfile {
	out := make([]BFDProfile, 0, len(builtinBFD))
	for _, b := range builtinBFD {
		out = append(out, BFDProfile{Name: b.name, Comment: b.comment, Builtin: true,
			Options: bgpopt.BFDSet{"transmit_interval": b.tx, "receive_interval": b.rx, "detect_multiplier": b.mult}})
	}
	return out
}

// IsBuiltinBFD reports whether a name is that of a built-in BFD profile.
func IsBuiltinBFD(name string) bool {
	for _, b := range builtinBFD {
		if b.name == name {
			return true
		}
	}
	return false
}
