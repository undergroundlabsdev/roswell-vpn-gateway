// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Linux device names, table numbers and settings (INSTALL §3, D42, D43).
// Nothing outside this file knows them.
const (
	holdName      = "VR-HOLD"
	holdTable     = 1999
	outsideBase   = 1000  // VR-OUT-nn uses 1000 + nn
	vpnBase       = 10000 // VR-<n> uses 10000 + n
	isolateMetric = 4278198272
	linuxAlias    = "roswell"
)

// LinuxPaths is the path table for Linux (SPEC §2.1 rule 5).
var LinuxPaths = Paths{StateDir: "/var/lib/roswell", Socket: "/run/roswell/vgwd.sock"}

// Linux is the Linux backend. Root and SysRoot exist so tests can point the
// file reads somewhere else; they are "/" in production.
type Linux struct {
	SysRoot  string // parent of sys/, proc/, etc/ and dev/
	StateDir string
	// run executes a system program; tests replace it.
	run func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// NewLinux returns the backend for the running system.
func NewLinux() *Linux { return &Linux{SysRoot: "/", StateDir: LinuxPaths.StateDir, run: runCommand} }

func deviceOf(in Instance) (name string, table uint32) {
	switch in.Kind {
	case Outside:
		return in.Label(), uint32(outsideBase + in.Number)
	case VPN:
		return in.Label(), uint32(vpnBase + in.Number)
	}
	return holdName, holdTable
}

// instanceOf is the reverse of deviceOf; ok is false for a VRF that is not
// one of the product's.
func instanceOf(name string, table uint32) (Instance, bool) {
	var in Instance
	switch {
	case name == holdName:
		in = Instance{Kind: Hold}
	case strings.HasPrefix(name, "VR-OUT-"):
		in = Instance{Kind: Outside, Number: atoi(name[len("VR-OUT-"):])}
	case strings.HasPrefix(name, "VR-"):
		in = Instance{Kind: VPN, Number: atoi(name[len("VR-"):])}
	default:
		return Instance{}, false
	}
	if in.Valid() != nil {
		return Instance{}, false
	}
	if n, t := deviceOf(in); n != name || t != table {
		return Instance{}, false
	}
	return in, true
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
		if n > MaxVPN {
			return -1
		}
	}
	if s == "" {
		return -1
	}
	return n
}

func (l *Linux) sys(parts ...string) string {
	return filepath.Join(append([]string{l.SysRoot, "sys"}, parts...)...)
}

func (l *Linux) proc(parts ...string) string {
	return filepath.Join(append([]string{l.SysRoot, "proc"}, parts...)...)
}

// physicalEthernet reports whether the device is a real Ethernet port: it
// has a bus device behind it, is of Ethernet type and is not wireless.
func (l *Linux) physicalEthernet(name string, link netlink.Link) bool {
	if link.Attrs().EncapType != "ether" || link.Type() != "device" {
		return false
	}
	if _, err := os.Stat(l.sys("class", "net", name, "device")); err != nil {
		return false
	}
	for _, w := range []string{"wireless", "phy80211"} {
		if _, err := os.Stat(l.sys("class", "net", name, w)); err == nil {
			return false
		}
	}
	return true
}

// dataPort reports whether the device is one a label can be given to: a
// real Ethernet port, or a VLAN sub-interface the product made on one.
func (l *Linux) dataPort(name string, link netlink.Link) bool {
	if _, isVLAN := link.(*netlink.Vlan); isVLAN {
		return madeByProduct(link)
	}
	return l.physicalEthernet(name, link)
}

func (l *Linux) driver(name string) string {
	t, err := os.Readlink(l.sys("class", "net", name, "device", "driver"))
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

// Ports implements Net.
func (l *Linux) Ports(ctx context.Context) ([]Port, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	vrfs := map[int]Instance{}
	foreign := map[int]bool{}
	for _, lk := range links {
		if v, ok := lk.(*netlink.Vrf); ok {
			if in, ok := instanceOf(v.Name, v.Table); ok {
				vrfs[v.Index] = in
			} else {
				foreign[v.Index] = true
			}
		}
	}
	routes, err := l.DefaultRoutes(ctx)
	if err != nil {
		return nil, err
	}
	hasDefault := map[string]bool{}
	for _, r := range routes {
		hasDefault[r.Port] = true
	}
	var out []Port
	for _, lk := range links {
		a := lk.Attrs()
		vl, isVLAN := lk.(*netlink.Vlan)
		isVLAN = isVLAN && madeByProduct(lk)
		if !isVLAN && !l.physicalEthernet(a.Name, lk) {
			continue
		}
		p := Port{
			Name:         a.Name,
			Index:        a.Index,
			Driver:       l.driver(a.Name),
			AdminUp:      a.Flags&unix.IFF_UP != 0,
			InDefault:    a.MasterIndex == 0,
			DefaultRoute: hasDefault[a.Name],
		}
		p.LinkUp = p.AdminUp && a.OperState != netlink.OperDown && a.OperState != netlink.OperLowerLayerDown &&
			a.OperState != netlink.OperNotPresent
		if a.HardwareAddr != nil {
			p.MAC = a.HardwareAddr.String()
		}
		p.Speed, p.Duplex = l.linkSpeed(a.Name)
		if in, ok := vrfs[a.MasterIndex]; ok {
			p.In = &in
		}
		if isVLAN {
			p.VLAN = vl.VlanId
			for _, other := range links {
				if other.Attrs().Index == a.ParentIndex {
					p.Parent = other.Attrs().Name
				}
			}
		}
		addrs, err := netlink.AddrList(lk, netlink.FAMILY_ALL)
		if err != nil {
			return nil, fmt.Errorf("addresses of %s: %w", a.Name, err)
		}
		for _, ad := range addrs {
			ip, ok := netip.AddrFromSlice(ad.IP)
			if !ok {
				continue
			}
			ones, _ := ad.Mask.Size()
			p.Addrs = append(p.Addrs, netip.PrefixFrom(ip.Unmap(), ones))
		}
		out = append(out, p)
	}
	// In the order the operating system has them (its interface index, as
	// "ip link" lists them), so that enX10 follows enX9 and not enX1.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Index != out[j].Index {
			return out[i].Index < out[j].Index
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// DefaultRoutes implements Net.
func (l *Linux) DefaultRoutes(context.Context) ([]DefaultRoute, error) {
	var out []DefaultRoute
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		routes, err := netlink.RouteListFiltered(fam, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, err
		}
		for _, r := range routes {
			if r.Type != unix.RTN_UNICAST {
				continue
			}
			if r.Dst != nil {
				if ones, _ := r.Dst.Mask.Size(); ones != 0 || !r.Dst.IP.IsUnspecified() {
					continue
				}
			}
			lk, err := netlink.LinkByIndex(r.LinkIndex)
			if err != nil {
				continue
			}
			d := DefaultRoute{Port: lk.Attrs().Name, V6: fam == unix.AF_INET6}
			if gw, ok := netip.AddrFromSlice(r.Gw); ok {
				d.Gateway = gw.Unmap()
			}
			out = append(out, d)
		}
	}
	return out, nil
}

// Instances implements Net.
func (l *Linux) Instances(context.Context) ([]Instance, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	var out []Instance
	for _, lk := range links {
		if v, ok := lk.(*netlink.Vrf); ok {
			if in, ok := instanceOf(v.Name, v.Table); ok {
				out = append(out, in)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Number < out[j].Number
	})
	return out, nil
}

// EnsureInstance implements Net.
func (l *Linux) EnsureInstance(_ context.Context, in Instance) error {
	if err := in.Valid(); err != nil {
		return err
	}
	name, table := deviceOf(in)
	lk, err := netlink.LinkByName(name)
	var notFound netlink.LinkNotFoundError
	switch {
	case errors.As(err, &notFound):
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: attrs, Table: table}); err != nil {
			return fmt.Errorf("create %s: %w", name, err)
		}
		if lk, err = netlink.LinkByName(name); err != nil {
			return err
		}
		if err := netlink.LinkSetAlias(lk, linuxAlias); err != nil {
			return fmt.Errorf("mark %s: %w", name, err)
		}
	case err != nil:
		return err
	default:
		v, ok := lk.(*netlink.Vrf)
		if !ok {
			return fmt.Errorf("%s exists and is not a VRF", name)
		}
		if v.Table != table {
			return fmt.Errorf("%s exists with table %d, expected %d", name, v.Table, table)
		}
	}
	// A lookup that finds nothing in the instance stops there instead of
	// continuing in the default (management) instance.
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		r := &netlink.Route{Table: int(table), Type: unix.RTN_UNREACHABLE, Priority: isolateMetric, Family: fam}
		if fam == unix.AF_INET {
			r.Dst = &defaultV4
		} else {
			r.Dst = &defaultV6
		}
		if err := netlink.RouteReplace(r); err != nil {
			return fmt.Errorf("isolation route in %s: %w", name, err)
		}
	}
	if err := netlink.LinkSetUp(lk); err != nil {
		return fmt.Errorf("switch on %s: %w", name, err)
	}
	return nil
}

// RemoveInstance implements Net.
func (l *Linux) RemoveInstance(_ context.Context, in Instance) error {
	name, table := deviceOf(in)
	lk, err := netlink.LinkByName(name)
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		return nil
	}
	if err != nil {
		return err
	}
	v, ok := lk.(*netlink.Vrf)
	if !ok || v.Table != table {
		return fmt.Errorf("%s is not one of the product's routing instances", name)
	}
	links, err := netlink.LinkList()
	if err != nil {
		return err
	}
	for _, m := range links {
		if m.Attrs().MasterIndex == lk.Attrs().Index {
			return fmt.Errorf("%s still holds %s", name, m.Attrs().Name)
		}
	}
	return netlink.LinkDel(lk)
}

// HoldPort implements Net.
func (l *Linux) HoldPort(_ context.Context, port string) error {
	lk, err := netlink.LinkByName(port)
	if err != nil {
		return err
	}
	if !l.dataPort(port, lk) {
		return fmt.Errorf("%s is not a physical Ethernet port", port)
	}
	hold, err := netlink.LinkByName(holdName)
	if err != nil {
		return fmt.Errorf("%s: %w", holdName, err)
	}
	// 1. IPv6 off, before the port is ever switched on outside the hold
	// instance: no link-local address, no router advertisements, no SLAAC.
	for _, kv := range [][2]string{{"disable_ipv6", "1"}, {"accept_ra", "0"}, {"autoconf", "0"}} {
		if err := l.setParam(filepath.Join("net", "ipv6", "conf", port, kv[0]), kv[1]); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	// 2. No addresses: a port returning to hold keeps them otherwise (D85).
	addrs, err := netlink.AddrList(lk, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	for i := range addrs {
		if err := netlink.AddrDel(lk, &addrs[i]); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			return fmt.Errorf("remove %s from %s: %w", addrs[i].IPNet, port, err)
		}
	}
	// 3. Into the hold instance.
	if lk.Attrs().MasterIndex != hold.Attrs().Index {
		if err := netlink.LinkSetMasterByIndex(lk, hold.Attrs().Index); err != nil {
			return fmt.Errorf("place %s in %s: %w", port, holdName, err)
		}
	}
	// 4. Link up, so that the UI can show link state (D68).
	if err := netlink.LinkSetUp(lk); err != nil {
		return fmt.Errorf("switch on %s: %w", port, err)
	}
	return nil
}

// IsolateManagement implements Net.
func (l *Linux) IsolateManagement(context.Context) error {
	for _, k := range []string{"tcp_l3mdev_accept", "udp_l3mdev_accept", "raw_l3mdev_accept"} {
		if err := l.setParam(filepath.Join("net", "ipv4", k), "0"); err != nil {
			return err
		}
	}
	return nil
}

// setParam writes a kernel parameter if it does not already have the value.
func (l *Linux) setParam(key, val string) error {
	path := l.proc("sys", key)
	cur, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(cur)) == val {
		return nil
	}
	if err := os.WriteFile(path, []byte(val), 0o644); err != nil {
		return fmt.Errorf("kernel setting %s=%s: %w", strings.ReplaceAll(key, "/", "."), val, err)
	}
	return nil
}

// OSRelease implements Host.
func (l *Linux) OSRelease() (string, string, error) {
	f, err := os.Open(filepath.Join(l.SysRoot, "etc", "os-release"))
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	var id, ver string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			ver = v
		}
	}
	return id, ver, sc.Err()
}

// Arch implements Host.
func (l *Linux) Arch() string { return runtime.GOARCH }

// MemoryBytes implements Host.
func (l *Linux) MemoryBytes() (uint64, error) {
	f, err := os.Open(l.proc("meminfo"))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var kb uint64
		if _, err := fmt.Sscanf(sc.Text(), "MemTotal: %d kB", &kb); err == nil {
			return kb * 1024, nil
		}
	}
	return 0, errors.New("MemTotal not found")
}

// FreeDiskBytes implements Host. The state directory may not exist yet, so
// the nearest existing parent is measured.
func (l *Linux) FreeDiskBytes() (uint64, error) {
	dir := l.StateDir
	for {
		var st unix.Statfs_t
		err := unix.Statfs(dir, &st)
		if err == nil {
			return st.Bavail * uint64(st.Bsize), nil
		}
		if !errors.Is(err, unix.ENOENT) || dir == "/" || dir == "." {
			return 0, err
		}
		dir = filepath.Dir(dir)
	}
}

// IsRoot implements Host.
func (l *Linux) IsRoot() bool { return os.Geteuid() == 0 }

// SessionStart returns when the login session of this process began, in
// nanoseconds since 1970, or 0 when it cannot be told. It is the start
// time of the session's first process, which the kernel keeps.
func (l *Linux) SessionStart() int64 {
	sid, err := unix.Getsid(0)
	if err != nil {
		return 0
	}
	stat, err := os.ReadFile(l.proc(fmt.Sprint(sid), "stat"))
	if err != nil {
		return 0
	}
	// The fields after the program name, which may itself hold spaces
	// and brackets: the start time is the 22nd field of the line.
	rest := string(stat)
	if i := strings.LastIndex(rest, ")"); i >= 0 {
		rest = rest[i+1:]
	}
	f := strings.Fields(rest)
	if len(f) < 20 {
		return 0
	}
	ticks, err := strconv.ParseInt(f[19], 10, 64)
	if err != nil {
		return 0
	}
	var boot int64
	all, _ := os.ReadFile(l.proc("stat"))
	for _, line := range strings.Split(string(all), "\n") {
		if strings.HasPrefix(line, "btime ") {
			boot, _ = strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64)
		}
	}
	if boot == 0 {
		return 0
	}
	const ticksPerSecond = 100 // USER_HZ, the same on every Linux architecture
	// The boot time is known to the second only; a session is taken to be
	// a second older than computed, so that it never looks newer than it is.
	return (boot-1)*1e9 + ticks*(1e9/ticksPerSecond)
}
