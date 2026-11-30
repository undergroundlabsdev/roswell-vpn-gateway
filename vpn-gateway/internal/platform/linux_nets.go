// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import "net"

var (
	defaultV4 = net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	defaultV6 = net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
)
