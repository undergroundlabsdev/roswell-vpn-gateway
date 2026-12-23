// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"fmt"
	"net"
)

// ListenControl opens vgwd's control socket, openable by root and by the
// API server's group only.
func (l *Linux) ListenControl(apiGID uint32) (net.Listener, error) {
	ln, err := l.ListenUnixFor(l.path(LinuxPaths.Socket), apiGID)
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(true)
	return ln, nil
}

// ControlSocket is the path the command-line tool connects to.
func (l *Linux) ControlSocket() string { return l.path(LinuxPaths.Socket) }

// AllowedPeer returns a check for vgwd's control socket: the process at the
// other end must run as root (the command-line tool on the console) or as
// the API server's user. The socket's permissions already say so; this
// asks the kernel as well (SPEC §9).
func (l *Linux) AllowedPeer(apiUID uint32) func(net.Conn) error {
	return func(c net.Conn) error {
		uid, err := l.PeerUID(c)
		if err != nil {
			return err
		}
		if uid != 0 && uid != apiUID {
			return fmt.Errorf("this process cannot connect to vgwd")
		}
		return nil
	}
}
