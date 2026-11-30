// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	tunnelPrefix  = "TUN-"
	tunnelMTU     = 1400
	routeProtocol = 201 // marks the product's own routes
)

func tunnelName(id uint32) string { return fmt.Sprintf("%s%04d", tunnelPrefix, id) }

// TunnelDevice implements DataPlane.
func (l *Linux) TunnelDevice(id uint32) string { return tunnelName(id) }

func (l *Linux) vrf(in Instance) (netlink.Link, uint32, error) {
	name, table := deviceOf(in)
	lk, err := netlink.LinkByName(name)
	if err != nil {
		return nil, 0, fmt.Errorf("routing instance %s: %w", in.Label(), err)
	}
	return lk, table, nil
}

// EnableForwarding implements DataPlane.
func (l *Linux) EnableForwarding(_ context.Context, mgmtPort string) error {
	// Reverse-path filtering is off on the data plane: traffic may leave
	// by one gateway and return by another (SPEC §7). The management
	// interface keeps the filtering it has today.
	all, _ := os.ReadFile(l.proc("sys", "net/ipv4/conf/all/rp_filter"))
	own, _ := os.ReadFile(l.proc("sys", "net/ipv4/conf", mgmtPort, "rp_filter"))
	if a, o := strings.TrimSpace(string(all)), strings.TrimSpace(string(own)); a > o {
		if err := l.setParam(filepath.Join("net/ipv4/conf", mgmtPort, "rp_filter"), a); err != nil {
			return err
		}
	}
	for _, kv := range [][2]string{
		{"net/ipv4/conf/all/rp_filter", "0"},
		{"net/ipv4/conf/default/rp_filter", "0"},
		// With IPv6 forwarding on, an interface stops accepting router
		// advertisements unless told otherwise: management would lose its
		// IPv6 default route (D86).
		{filepath.Join("net/ipv6/conf", mgmtPort, "accept_ra"), "2"},
		{"net/ipv4/ip_forward", "1"},
		{"net/ipv6/conf/all/forwarding", "1"},
	} {
		if err := l.setParam(kv[0], kv[1]); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// syncAddrs makes the device carry exactly addrs. Link-local IPv6
// addresses made by the kernel are not touched.
func syncAddrs(lk netlink.Link, addrs []netip.Prefix) error {
	want := map[netip.Prefix]bool{}
	for _, a := range addrs {
		want[a] = true
	}
	cur, err := netlink.AddrList(lk, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	for i := range cur {
		ip, ok := netip.AddrFromSlice(cur[i].IP)
		if !ok {
			continue
		}
		ones, _ := cur[i].Mask.Size()
		p := netip.PrefixFrom(ip.Unmap(), ones)
		if want[p] {
			delete(want, p)
			continue
		}
		if p.Addr().IsLinkLocalUnicast() && p.Addr().Is6() {
			continue
		}
		// A cluster address is put on and taken off by its own daemon (D248).
		if isLeft(lk.Attrs().Name, p) {
			continue
		}
		if err := netlink.AddrDel(lk, &cur[i]); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
	}
	for p := range want {
		a := &netlink.Addr{IPNet: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}}
		if err := netlink.AddrReplace(lk, a); err != nil {
			return fmt.Errorf("add %s: %w", p, err)
		}
	}
	return nil
}

// dataIPv6 switches IPv6 on for a data interface without letting it
// configure itself: no router advertisements, no SLAAC.
func (l *Linux) dataIPv6(dev string) error {
	for _, kv := range [][2]string{{"accept_ra", "0"}, {"autoconf", "0"}, {"disable_ipv6", "0"}} {
		if err := l.setParam(filepath.Join("net/ipv6/conf", dev, kv[0]), kv[1]); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := l.setParam(filepath.Join("net/ipv4/conf", dev, "rp_filter"), "0"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// PlacePort implements DataPlane.
func (l *Linux) PlacePort(_ context.Context, port string, in Instance, addrs []netip.Prefix, mtu int) error {
	if in.Kind == Hold {
		return fmt.Errorf("use HoldPort for the hold instance")
	}
	lk, err := netlink.LinkByName(port)
	if err != nil {
		return err
	}
	if !l.dataPort(port, lk) {
		return fmt.Errorf("%s is not a physical Ethernet port", port)
	}
	master, _, err := l.vrf(in)
	if err != nil {
		return err
	}
	// Into the instance first, then IPv6 on: nothing the port learns can
	// land in the management routing instance (D85).
	if lk.Attrs().MasterIndex != master.Attrs().Index {
		for _, k := range []string{"accept_ra", "autoconf"} {
			if err := l.setParam(filepath.Join("net/ipv6/conf", port, k), "0"); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		if err := netlink.LinkSetMasterByIndex(lk, master.Attrs().Index); err != nil {
			return fmt.Errorf("place %s in %s: %w", port, in.Label(), err)
		}
	}
	if err := l.dataIPv6(port); err != nil {
		return err
	}
	if mtu != 0 && lk.Attrs().MTU != mtu {
		if err := netlink.LinkSetMTU(lk, mtu); err != nil {
			return fmt.Errorf("MTU of %s: %w", port, err)
		}
	}
	if err := netlink.LinkSetUp(lk); err != nil {
		return err
	}
	if err := syncAddrs(lk, addrs); err != nil {
		return fmt.Errorf("%s: %w", port, err)
	}
	return nil
}

// EnsureTunnel implements DataPlane.
func (l *Linux) EnsureTunnel(_ context.Context, id uint32, vr, outside Instance, addrs []netip.Prefix, mtu int) error {
	name := tunnelName(id)
	out, _, err := l.vrf(outside)
	if err != nil {
		return err
	}
	master, _, err := l.vrf(vr)
	if err != nil {
		return err
	}
	if mtu == 0 {
		mtu = tunnelMTU
	}
	lk, err := netlink.LinkByName(name)
	if err == nil {
		// The kernel cannot change where an existing tunnel device looks
		// up its encrypted packets (D94): a device pointing elsewhere is
		// replaced.
		x, ok := lk.(*netlink.Xfrmi)
		if !ok || x.Ifid != id || x.Attrs().ParentIndex != out.Attrs().Index {
			if err := netlink.LinkDel(lk); err != nil {
				return fmt.Errorf("replace %s: %w", name, err)
			}
			lk = nil
		}
	} else {
		var nf netlink.LinkNotFoundError
		if !errors.As(err, &nf) {
			return err
		}
		lk = nil
	}
	if lk == nil {
		attrs := netlink.NewLinkAttrs()
		attrs.Name, attrs.ParentIndex, attrs.MTU = name, out.Attrs().Index, mtu
		if err := netlink.LinkAdd(&netlink.Xfrmi{LinkAttrs: attrs, Ifid: id}); err != nil {
			return fmt.Errorf("create %s: %w", name, err)
		}
		if lk, err = netlink.LinkByName(name); err != nil {
			return err
		}
		if err := netlink.LinkSetAlias(lk, linuxAlias); err != nil {
			return err
		}
	}
	if lk.Attrs().MasterIndex != master.Attrs().Index {
		if err := netlink.LinkSetMasterByIndex(lk, master.Attrs().Index); err != nil {
			return fmt.Errorf("place %s in %s: %w", name, vr.Label(), err)
		}
	}
	if err := l.dataIPv6(name); err != nil {
		return err
	}
	if lk.Attrs().MTU != mtu {
		if err := netlink.LinkSetMTU(lk, mtu); err != nil {
			return err
		}
	}
	if err := netlink.LinkSetUp(lk); err != nil {
		return err
	}
	if err := syncAddrs(lk, addrs); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// Tunnels implements DataPlane.
func (l *Linux) Tunnels(context.Context) ([]uint32, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	var out []uint32
	for _, lk := range links {
		x, ok := lk.(*netlink.Xfrmi)
		if !ok || !strings.HasPrefix(x.Name, tunnelPrefix) {
			continue
		}
		if n, err := strconv.ParseUint(strings.TrimPrefix(x.Name, tunnelPrefix), 10, 32); err == nil && tunnelName(uint32(n)) == x.Name {
			out = append(out, uint32(n))
		}
	}
	return out, nil
}

// RemoveTunnel implements DataPlane.
func (l *Linux) RemoveTunnel(_ context.Context, id uint32) error {
	lk, err := netlink.LinkByName(tunnelName(id))
	var nf netlink.LinkNotFoundError
	if errors.As(err, &nf) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, ok := lk.(*netlink.Xfrmi); !ok {
		return fmt.Errorf("%s is not a tunnel device", tunnelName(id))
	}
	return netlink.LinkDel(lk)
}

// SyncRoutes implements DataPlane.
func (l *Linux) SyncRoutes(_ context.Context, in Instance, routes []Route) error {
	_, table, err := l.vrf(in)
	if err != nil {
		return err
	}
	type key struct {
		dst    string
		metric int
	}
	want := map[key]bool{}
	for _, rt := range routes {
		r := &netlink.Route{
			Dst:      &net.IPNet{IP: rt.Dst.Addr().AsSlice(), Mask: net.CIDRMask(rt.Dst.Bits(), rt.Dst.Addr().BitLen())},
			Table:    int(table),
			Protocol: routeProtocol,
			Priority: rt.Metric,
			Family:   unix.AF_INET6,
		}
		if rt.Dst.Addr().Is4() {
			r.Family = unix.AF_INET
		}
		if rt.Discard {
			r.Type = unix.RTN_BLACKHOLE
		} else {
			lk, err := netlink.LinkByName(rt.Device)
			if err != nil {
				return fmt.Errorf("route %s: device %s: %w", rt.Dst, rt.Device, err)
			}
			r.LinkIndex, r.Scope = lk.Attrs().Index, netlink.SCOPE_LINK
			if rt.Via.IsValid() {
				r.Gw, r.Scope = rt.Via.AsSlice(), netlink.SCOPE_UNIVERSE
			}
		}
		if err := netlink.RouteReplace(r); err != nil {
			return fmt.Errorf("route %s in %s: %w", rt.Dst, in.Label(), err)
		}
		want[key{rt.Dst.String(), rt.Metric}] = true
	}
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		have, err := netlink.RouteListFiltered(fam, &netlink.Route{Table: int(table), Protocol: routeProtocol},
			netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
		if err != nil {
			return err
		}
		for i := range have {
			dst := "0.0.0.0/0"
			if fam == unix.AF_INET6 {
				dst = "::/0"
			}
			if have[i].Dst != nil {
				if a, ok := netip.AddrFromSlice(have[i].Dst.IP); ok {
					ones, _ := have[i].Dst.Mask.Size()
					dst = netip.PrefixFrom(a.Unmap(), ones).String()
				}
			}
			if !want[key{dst, have[i].Priority}] {
				if err := netlink.RouteDel(&have[i]); err != nil && !errors.Is(err, unix.ESRCH) {
					return fmt.Errorf("remove route %s from %s: %w", dst, in.Label(), err)
				}
			}
		}
	}
	return nil
}
