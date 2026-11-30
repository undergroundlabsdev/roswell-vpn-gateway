// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux && !amd64

package platform

// No filter of its own on this architecture: installSeccomp does nothing.
// The product supports amd64 alone (D310); this keeps the package building
// elsewhere, for its tests.
const (
	auditArch  = 0
	syscallBit = 0
)

var archRefused []uintptr
