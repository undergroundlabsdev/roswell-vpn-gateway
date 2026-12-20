// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"

	"roswell-vpn-gateway/internal/watch"
)

// The cluster addresses (D248) are moved by the distribution's keepalived,
// with the gateway's file as its only configuration.
const (
	failoverService = "keepalived"
	failoverProgram = "/usr/sbin/keepalived"
	failoverConf    = "/etc/keepalived/keepalived.conf"
)

// left are the addresses the address sync does not touch, by device.
var left struct {
	sync.Mutex
	by map[string]map[netip.Prefix]bool
}

// LeaveAddresses implements Routing.
func (l *Linux) LeaveAddresses(byDevice map[string][]netip.Prefix) {
	left.Lock()
	defer left.Unlock()
	left.by = map[string]map[netip.Prefix]bool{}
	for d, list := range byDevice {
		left.by[d] = map[netip.Prefix]bool{}
		for _, p := range list {
			left.by[d][p] = true
		}
	}
}

func isLeft(device string, p netip.Prefix) bool {
	left.Lock()
	defer left.Unlock()
	return left.by[device][p]
}

// HasAddress implements Routing.
func (l *Linux) HasAddress(_ context.Context, device string, addr netip.Addr) bool {
	lk, err := netlink.LinkByName(device)
	if err != nil {
		return false
	}
	cur, err := netlink.AddrList(lk, netlink.FAMILY_ALL)
	if err != nil {
		return false
	}
	for i := range cur {
		if ip, ok := netip.AddrFromSlice(cur[i].IP); ok && ip.Unmap() == addr {
			return true
		}
	}
	return false
}

// ApplyFailover implements Routing. vgwd starts and stops the daemon and
// never enables or disables it (D315): it starts it at every boot when
// cluster addresses are configured, and the watchdog starts it again when it
// is not running.
func (l *Linux) ApplyFailover(ctx context.Context, conf string, on bool) (bool, error) {
	_, inactive := l.run(ctx, "systemctl", "is-active", "--quiet", failoverService)
	path := l.path(failoverConf)
	svc := watch.Service{Unit: failoverService + ".service"}
	if !on {
		changed := false
		// Watched no longer first, so that the watchdog does not start it again.
		if err := l.wantService(svc, false); err != nil {
			return false, err
		}
		if inactive == nil {
			// Stopping it takes the addresses off this member.
			if _, err := l.run(ctx, "systemctl", "stop", failoverService); err != nil {
				return false, fmt.Errorf("stop the cluster address daemon: %w", err)
			}
			changed = true
		}
		if _, err := os.Stat(path); err == nil {
			_ = os.Remove(path)
			changed = true
		}
		return changed, nil
	}
	if !l.installed(failoverProgram) {
		return false, fmt.Errorf("cluster addresses are configured, but the daemon that moves them is not installed on this gateway (package keepalived)")
	}
	cur, _ := os.ReadFile(path)
	if string(cur) == conf && inactive == nil {
		return false, l.wantService(svc, true)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	if err := writeIfChanged(path, []byte(conf), 0o640); err != nil {
		return false, err
	}
	// Running, it reads the file again and keeps the addresses it holds;
	// a restart would hand them to the other member.
	verb := "reload"
	if inactive != nil {
		verb = "start"
	}
	if out, err := l.run(ctx, "systemctl", verb, failoverService); err != nil {
		return false, fmt.Errorf("%s the cluster address daemon: %w: %s", verb, err, strings.TrimSpace(string(out)))
	}
	return true, l.wantService(svc, true)
}

// ReleaseFailover implements Routing. Stopping, the daemon tells the other
// member at once; started again, it waits and takes nothing back.
func (l *Linux) ReleaseFailover(ctx context.Context) error {
	if out, err := l.run(ctx, "systemctl", "restart", failoverService); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// TerminateIKE implements IKE.
func (l *Linux) TerminateIKE(ctx context.Context, out Instance, name string) error {
	_, err := l.swanctl(ctx, out, "--terminate", "--ike", name, "--force", "--timeout", "3")
	return err
}
