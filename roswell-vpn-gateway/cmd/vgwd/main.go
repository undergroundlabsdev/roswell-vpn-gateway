// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Command vgwd is the apply daemon (SPEC §9). Its code is in package vgwd,
// where it is tested (S1, D296).
package main

import "roswell-vpn-gateway/internal/vgwd"

func main() { vgwd.Main() }
