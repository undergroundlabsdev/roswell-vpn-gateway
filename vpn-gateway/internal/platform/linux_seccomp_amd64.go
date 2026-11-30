// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import "golang.org/x/sys/unix"

const (
	auditArch = unix.AUDIT_ARCH_X86_64
	// syscallBit marks the x32 call table, which a filter of x86-64
	// numbers would not see: it is refused whole.
	syscallBit = 0x40000000
)

// What only x86-64 has: port I/O, and the old library loader.
var archRefused = []uintptr{unix.SYS_IOPL, unix.SYS_IOPERM, unix.SYS_USELIB}
