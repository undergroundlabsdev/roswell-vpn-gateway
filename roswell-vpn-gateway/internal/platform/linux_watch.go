// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"os"

	"roswell-vpn-gateway/internal/watch"
)

// The watchdog (D315) runs the minor daemons vgwd wants and watches the
// services vgwd starts; vgwd says which in the watchdog's file.

// wantDaemon has the watchdog run a minor daemon, or stop it (no Argv). It
// reports whether that changed anything.
func (l *Linux) wantDaemon(d watch.Daemon) (bool, error) {
	return watch.UpdateWant(l.SysRoot, func(w *watch.Want) { w.SetDaemon(d) })
}

// wantService has the watchdog watch a service vgwd started, or no longer.
func (l *Linux) wantService(s watch.Service, on bool) error {
	_, err := watch.UpdateWant(l.SysRoot, func(w *watch.Want) { w.SetService(s, on) })
	return err
}

// stamp is what changes when a daemon's settings do.
func stamp(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:8])
}

// installed reports whether a program is there.
func (l *Linux) installed(program string) bool {
	fi, err := os.Stat(l.path(program))
	return err == nil && !fi.IsDir()
}
