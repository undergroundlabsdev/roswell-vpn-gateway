// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"errors"
	"net/netip"
	"regexp"
)

// ParseAddr reads an IP address of the configuration. One with a zone
// (fe80::1%eth0) is refused: the netip package takes anything after the %,
// spaces and line breaks included, and gives it back when the address is
// written into the files of the packet filter, the routing daemon and the
// system (D359). Nothing the gateway configures needs a zone: the
// interface has a field of its own.
func ParseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err == nil && a.Zone() != "" {
		return netip.Addr{}, errors.New("an address is written without a zone")
	}
	return a, err
}

// reZone is the name of a network interface, as the kernel allows one.
var reZone = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)

// ParseNameServer reads the address of a name server. One on the link is
// written with its interface in resolv.conf, so a zone that is an
// interface's name, and nothing else, is allowed here.
func ParseNameServer(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err == nil && a.Zone() != "" && !reZone.MatchString(a.Zone()) {
		return netip.Addr{}, errors.New("the zone is not the name of an interface")
	}
	return a, err
}
