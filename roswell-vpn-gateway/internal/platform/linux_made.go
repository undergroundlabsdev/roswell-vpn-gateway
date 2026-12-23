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
	"regexp"
	"strconv"

	"github.com/vishvananda/netlink"
)

// VLAN and loopback devices. The product marks the ones it makes, and only
// ever removes devices that carry its mark.
const (
	loopbackPrefix = "LO-"
	maxDevName     = 15
)

// VLANDevice implements DataPlane. The usual name is port.vlan; where that
// is longer than a device name may be, the port's number in the kernel
// takes the place of its name.
func (l *Linux) VLANDevice(port string, vlan int) string {
	name := fmt.Sprintf("%s.%d", port, vlan)
	if len(name) <= maxDevName {
		return name
	}
	idx := 0
	if lk, err := netlink.LinkByName(port); err == nil {
		idx = lk.Attrs().Index
	}
	return fmt.Sprintf("vl%d.%d", idx, vlan)
}

// LoopbackDevice implements DataPlane.
func (l *Linux) LoopbackDevice(id uint32) string { return fmt.Sprintf("%s%04d", loopbackPrefix, id) }

// The names of before D202: a number of two digits at least, and no more
// leading zeros than that.
var reOldName = regexp.MustCompile(`^(VR-OUT-|TUN-|LO-)([0-9]{2}|[1-9][0-9]{2,5})$`)

// RenameOld implements DataPlane.
func (l *Linux) RenameOld(context.Context) ([]string, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	var did []string
	// The IKE daemons' directories of before, which hold what the daemons
	// were given, pre-shared keys among it: the daemons of now have their
	// own, written anew, and nothing reads these.
	for _, root := range []string{ikeConfRoot, ikeRunRoot} {
		entries, _ := os.ReadDir(l.path(root))
		for _, e := range entries {
			if m := reOldName.FindStringSubmatch(e.Name()); m != nil && m[1] == "VR-OUT-" && e.IsDir() {
				if err := os.RemoveAll(filepath.Join(l.path(root), e.Name())); err == nil {
					did = append(did, fmt.Sprintf("directory %s/%s removed: it was of the IKE daemon under its name of before", root, e.Name()))
				}
			}
		}
	}
	for _, lk := range links {
		name := lk.Attrs().Name
		m := reOldName.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		n, err := strconv.Atoi(m[2])
		if err != nil || n < 1 || n > 9999 {
			continue
		}
		// Only what is the product's: an outside routing instance with
		// the table of its number, a tunnel device, a loopback it made.
		switch v := lk.(type) {
		case *netlink.Vrf:
			if m[1] != "VR-OUT-" || n > MaxOutside || v.Table != uint32(outsideBase+n) {
				continue
			}
		case *netlink.Xfrmi:
			if m[1] != tunnelPrefix {
				continue
			}
		case *netlink.Dummy:
			if m[1] != loopbackPrefix || lk.Attrs().Alias != linuxAlias {
				continue
			}
		default:
			continue
		}
		to := fmt.Sprintf("%s%04d", m[1], n)
		if to == name {
			continue
		}
		if _, err := netlink.LinkByName(to); err == nil {
			continue // both are there: left for the apply to settle
		}
		if err := netlink.LinkSetName(lk, to); err != nil {
			// A system that renames no device while it is switched on.
			up := lk.Attrs().Flags&net.FlagUp != 0
			if derr := netlink.LinkSetDown(lk); derr != nil {
				return did, fmt.Errorf("rename %s to %s: %w", name, to, err)
			}
			if err := netlink.LinkSetName(lk, to); err != nil {
				return did, fmt.Errorf("rename %s to %s: %w", name, to, err)
			}
			if up {
				if err := netlink.LinkSetUp(lk); err != nil {
					return did, err
				}
			}
		}
		did = append(did, fmt.Sprintf("device %s is now %s", name, to))
	}
	return did, nil
}

// finish puts a device the product made into its instance, without ever
// letting it configure itself by IPv6 on the way (D85), and gives it
// exactly its addresses.
func (l *Linux) finish(lk netlink.Link, in Instance, addrs []netip.Prefix, mtu int) error {
	name := lk.Attrs().Name
	master, _, err := l.vrf(in)
	if err != nil {
		return err
	}
	if lk.Attrs().Alias != linuxAlias {
		if err := netlink.LinkSetAlias(lk, linuxAlias); err != nil {
			return err
		}
	}
	if lk.Attrs().MasterIndex != master.Attrs().Index {
		for _, k := range []string{"accept_ra", "autoconf"} {
			if err := l.setParam(filepath.Join("net/ipv6/conf", name, k), "0"); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		if err := netlink.LinkSetMasterByIndex(lk, master.Attrs().Index); err != nil {
			return fmt.Errorf("place %s in %s: %w", name, in.Label(), err)
		}
	}
	if err := l.dataIPv6(name); err != nil {
		return err
	}
	if mtu != 0 && lk.Attrs().MTU != mtu {
		if err := netlink.LinkSetMTU(lk, mtu); err != nil {
			return fmt.Errorf("MTU of %s: %w", name, err)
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

func missing(err error) bool {
	var nf netlink.LinkNotFoundError
	return errors.As(err, &nf)
}

// MakeVLAN implements DataPlane.
func (l *Linux) MakeVLAN(_ context.Context, port string, vlan int) (string, error) {
	if vlan < 1 || vlan > 4094 {
		return "", fmt.Errorf("VLAN %d is outside 1 to 4094", vlan)
	}
	parent, err := netlink.LinkByName(port)
	if err != nil {
		return "", err
	}
	if !l.physicalEthernet(port, parent) {
		return "", fmt.Errorf("%s is not a physical Ethernet port", port)
	}
	name := l.VLANDevice(port, vlan)
	lk, err := netlink.LinkByName(name)
	switch {
	case err == nil:
		v, ok := lk.(*netlink.Vlan)
		if !ok || lk.Attrs().Alias != linuxAlias {
			return "", fmt.Errorf("a device named %s exists, and the gateway did not make it", name)
		}
		if v.VlanId != vlan || v.ParentIndex != parent.Attrs().Index {
			return "", fmt.Errorf("the device %s is not VLAN %d on %s", name, vlan, port)
		}
		return name, nil
	case !missing(err):
		return "", err
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name, attrs.ParentIndex = name, parent.Attrs().Index
	if err := netlink.LinkAdd(&netlink.Vlan{LinkAttrs: attrs, VlanId: vlan, VlanProtocol: netlink.VLAN_PROTOCOL_8021Q}); err != nil {
		return "", fmt.Errorf("create %s: %w", name, err)
	}
	if lk, err = netlink.LinkByName(name); err != nil {
		return "", err
	}
	// Marked as the product's, and never configuring itself by IPv6 while
	// it waits for its place (D85).
	if err := netlink.LinkSetAlias(lk, linuxAlias); err != nil {
		return "", err
	}
	for _, k := range []string{"accept_ra", "autoconf"} {
		if err := l.setParam(filepath.Join("net/ipv6/conf", name, k), "0"); err != nil && !os.IsNotExist(err) {
			return "", err
		}
	}
	return name, nil
}

// EnsureLoopback implements DataPlane.
func (l *Linux) EnsureLoopback(_ context.Context, id uint32, in Instance, addrs []netip.Prefix) error {
	name := l.LoopbackDevice(id)
	lk, err := netlink.LinkByName(name)
	switch {
	case err == nil:
		if _, ok := lk.(*netlink.Dummy); !ok || lk.Attrs().Alias != linuxAlias {
			return fmt.Errorf("a device named %s exists, and the gateway did not make it", name)
		}
	case missing(err):
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
			return fmt.Errorf("create %s: %w", name, err)
		}
		if lk, err = netlink.LinkByName(name); err != nil {
			return err
		}
	default:
		return err
	}
	return l.finish(lk, in, addrs, 0)
}

func madeByProduct(lk netlink.Link) bool {
	if lk.Attrs().Alias != linuxAlias {
		return false
	}
	switch lk.(type) {
	case *netlink.Vlan, *netlink.Dummy:
		return true
	}
	return false
}

// MadeDevices implements DataPlane.
func (l *Linux) MadeDevices(context.Context) ([]string, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, lk := range links {
		if madeByProduct(lk) {
			out = append(out, lk.Attrs().Name)
		}
	}
	return out, nil
}

// RemoveMadeDevice implements DataPlane.
func (l *Linux) RemoveMadeDevice(_ context.Context, name string) error {
	lk, err := netlink.LinkByName(name)
	if missing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !madeByProduct(lk) {
		return fmt.Errorf("the gateway did not make %s. The gateway does not change it", name)
	}
	return netlink.LinkDel(lk)
}
