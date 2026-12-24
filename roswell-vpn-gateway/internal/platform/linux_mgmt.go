// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"roswell-vpn-gateway/internal/safefile"
)

type ipAddrJSON struct {
	AddrInfo []struct {
		Family    string `json:"family"`
		Local     string `json:"local"`
		Prefixlen int    `json:"prefixlen"`
		Scope     string `json:"scope"`
		Dynamic   bool   `json:"dynamic"`
		Temporary bool   `json:"temporary"`
		Mngtmp    bool   `json:"mngtmpaddr"`
	} `json:"addr_info"`
}

type ipRouteJSON struct {
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway"`
	Dev      string `json:"dev"`
	Protocol string `json:"protocol"`
}

// staticAddrs returns the port's addresses that somebody set, not the ones
// it was given by DHCP or made from a router's announcement.
func (l *Linux) staticAddrs(ctx context.Context, port string) ([]netip.Prefix, error) {
	out, err := l.run(ctx, "ip", "-j", "addr", "show", "dev", port)
	if err != nil {
		return nil, err
	}
	var links []ipAddrJSON
	if err := json.Unmarshal(out, &links); err != nil {
		return nil, err
	}
	var res []netip.Prefix
	for _, ln := range links {
		for _, a := range ln.AddrInfo {
			if a.Scope != "global" || a.Dynamic || a.Temporary || a.Mngtmp {
				continue
			}
			if ip, err := netip.ParseAddr(a.Local); err == nil {
				res = append(res, netip.PrefixFrom(ip, a.Prefixlen))
			}
		}
	}
	return res, nil
}

func (l *Linux) mgmtRoutes(ctx context.Context, port string, v4 bool) ([]ipRouteJSON, error) {
	args := []string{"-j", "-4", "route", "show", "dev", port}
	if !v4 {
		args[1] = "-6"
	}
	out, err := l.run(ctx, "ip", args...)
	if err != nil {
		return nil, err
	}
	var rs []ipRouteJSON
	if len(strings.TrimSpace(string(out))) == 0 {
		return nil, nil
	}
	return rs, json.Unmarshal(out, &rs)
}

func (l *Linux) mgmtRecord() string { return filepath.Join(l.StateDir, "management-routes.json") }

// ManagementNow implements Management.
func (l *Linux) ManagementNow(ctx context.Context, port string) (MgmtSettings, error) {
	var s MgmtSettings
	s.Hostname, _ = os.Hostname()
	s.Domain = l.Domain()
	var err error
	if s.Addrs, err = l.staticAddrs(ctx, port); err != nil {
		return s, err
	}
	for _, v4 := range []bool{true, false} {
		rs, err := l.mgmtRoutes(ctx, port, v4)
		if err != nil {
			return s, err
		}
		for _, r := range rs {
			gw, err := netip.ParseAddr(r.Gateway)
			if err != nil {
				continue
			}
			// The same route can be there twice, at two metrics: a DHCP
			// client that takes the router's announcements itself (dhcpcd)
			// and the kernel's own handling of them each add the default
			// route by the router (D357). It is one gateway.
			if r.Dst == "default" {
				if !slices.Contains(s.Gateways, gw) {
					s.Gateways = append(s.Gateways, gw)
				}
			} else if dst, err := netip.ParsePrefix(r.Dst); err == nil && (r.Protocol == "static" || r.Protocol == "boot" || r.Protocol == "") {
				if rt := (MgmtRoute{Dst: dst, Via: gw}); !slices.Contains(s.Routes, rt) {
					s.Routes = append(s.Routes, rt)
				}
			} else if ip, err := netip.ParseAddr(r.Dst); err == nil && (r.Protocol == "static" || r.Protocol == "boot" || r.Protocol == "") {
				if rt := (MgmtRoute{Dst: netip.PrefixFrom(ip, ip.BitLen()), Via: gw}); !slices.Contains(s.Routes, rt) {
					s.Routes = append(s.Routes, rt)
				}
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(l.SysRoot, "etc", "resolv.conf")); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			f := strings.Fields(ln)
			switch {
			case len(f) >= 2 && f[0] == "nameserver":
				if a, err := netip.ParseAddr(f[1]); err == nil {
					s.DNS = append(s.DNS, a)
				}
			case len(f) >= 2 && (f[0] == "search" || f[0] == "domain"):
				s.Search = append(s.Search, f[1:]...)
			}
		}
	}
	return s, nil
}

// ApplyManagement implements Management.
func (l *Linux) ApplyManagement(ctx context.Context, port string, s MgmtSettings) ([]string, error) {
	var notes []string
	say := func(format string, a ...any) { notes = append(notes, fmt.Sprintf(format, a...)) }

	// The host name.
	if now, _ := os.Hostname(); s.Hostname != "" && s.Hostname != now {
		if _, err := l.run(ctx, "hostnamectl", "set-hostname", s.Hostname); err != nil {
			return notes, fmt.Errorf("host name: %w", err)
		}
		hosts := filepath.Join(l.SysRoot, "etc", "hosts")
		if b, err := os.ReadFile(hosts); err == nil && now != "" {
			lines := strings.Split(string(b), "\n")
			for i, ln := range lines {
				f := strings.Fields(ln)
				if len(f) >= 2 && strings.HasPrefix(f[0], "127.") {
					for j := 1; j < len(f); j++ {
						if f[j] == now || strings.HasPrefix(f[j], now+".") {
							f[j] = s.Hostname + strings.TrimPrefix(f[j], now)
						}
					}
					lines[i] = strings.Join(f, "\t")
				}
			}
			_ = writeFileAtomic(hosts, []byte(strings.Join(lines, "\n")), 0o644)
		}
		say("the host name is set to %s (it was %s)", s.Hostname, now)
	}

	// The domain: the full name on the line of /etc/hosts that names this
	// machine, as the setup wizard writes it (D376).
	if s.Domain != "" || s.NoDomain {
		if note, err := l.applyDomain(s.Domain); err != nil {
			return notes, fmt.Errorf("domain: %w", err)
		} else if note != "" {
			say("%s", note)
		}
	}

	// Addresses: the new ones first, then the ones that are no longer
	// wanted, family by family; addresses the port was given by DHCP or
	// made from a router's announcement are not touched.
	if len(s.Addrs) > 0 {
		have, err := l.staticAddrs(ctx, port)
		if err != nil {
			return notes, err
		}
		in := func(list []netip.Prefix, p netip.Prefix) bool {
			for _, x := range list {
				if x == p {
					return true
				}
			}
			return false
		}
		for _, a := range s.Addrs {
			if !in(have, a) {
				if _, err := l.run(ctx, "ip", "addr", "add", a.String(), "dev", port); err != nil {
					return notes, fmt.Errorf("management address %s: %w", a, err)
				}
				say("management address %s is added on %s", a, port)
			}
		}
		for _, a := range have {
			if s.has(a.Addr().Is4()) && !in(s.Addrs, a) {
				if _, err := l.run(ctx, "ip", "addr", "del", a.String(), "dev", port); err != nil {
					return notes, fmt.Errorf("management address %s: %w", a, err)
				}
				say("management address %s is removed from %s", a, port)
			}
		}
	}

	// Further management interfaces: out of the instance that holds unused
	// ports, switched on, and given their addresses.
	for _, m := range s.More {
		if _, err := l.run(ctx, "ip", "link", "set", "dev", m.Port, "nomaster"); err != nil {
			return notes, fmt.Errorf("management interface %s: %w", m.Port, err)
		}
		for _, kv := range [][2]string{{"disable_ipv6", "0"}} {
			_ = l.setParam(filepath.Join("net", "ipv6", "conf", m.Port, kv[0]), kv[1])
		}
		if _, err := l.run(ctx, "ip", "link", "set", "dev", m.Port, "up"); err != nil {
			return notes, fmt.Errorf("management interface %s: %w", m.Port, err)
		}
		have, err := l.staticAddrs(ctx, m.Port)
		if err != nil {
			return notes, err
		}
		for _, a := range m.Addrs {
			found := false
			for _, h := range have {
				found = found || h == a
			}
			if !found {
				if _, err := l.run(ctx, "ip", "addr", "add", a.String(), "dev", m.Port); err != nil {
					return notes, fmt.Errorf("management address %s: %w", a, err)
				}
				say("management address %s is added on %s", a, m.Port)
			}
		}
		for _, h := range have {
			wanted := false
			for _, a := range m.Addrs {
				wanted = wanted || h == a
			}
			if !wanted {
				if _, err := l.run(ctx, "ip", "addr", "del", h.String(), "dev", m.Port); err == nil {
					say("management address %s is removed from %s", h, m.Port)
				}
			}
		}
	}
	// A router is reached through the interface whose network it is in.
	devFor := func(via netip.Addr) string {
		for _, m := range s.More {
			for _, a := range m.Addrs {
				if a.Masked().Contains(via) {
					return m.Port
				}
			}
		}
		return port
	}

	// Default routes: one per family that has one here.
	for _, g := range s.Gateways {
		fam := "-4"
		if !g.Is4() {
			fam = "-6"
		}
		rs, err := l.mgmtRoutes(ctx, port, g.Is4())
		if err != nil {
			return notes, err
		}
		same := false
		for _, r := range rs {
			// Only routes somebody set: not those from DHCP or a router's
			// announcement. iproute2 leaves the protocol out for "boot".
			if r.Dst != "default" || (r.Protocol != "static" && r.Protocol != "boot" && r.Protocol != "") {
				continue
			}
			if r.Gateway == g.String() {
				same = true
			} else if _, err := l.run(ctx, "ip", fam, "route", "del", "default", "via", r.Gateway, "dev", port); err == nil {
				say("the default route through %s is removed", r.Gateway)
			}
		}
		if !same {
			if _, err := l.run(ctx, "ip", fam, "route", "replace", "default", "via", g.String(), "dev", devFor(g), "proto", "static"); err != nil {
				return notes, fmt.Errorf("default route by %s: %w", g, err)
			}
			say("the default route goes through %s", g)
		}
	}

	// Static routes: what was set here before and is gone is removed.
	var before []string
	if b, err := os.ReadFile(l.mgmtRecord()); err == nil {
		_ = json.Unmarshal(b, &before)
	}
	var now []string
	for _, r := range s.Routes {
		fam := "-4"
		if !r.Dst.Addr().Is4() {
			fam = "-6"
		}
		if _, err := l.run(ctx, "ip", fam, "route", "replace", r.Dst.String(), "via", r.Via.String(), "dev", devFor(r.Via), "proto", "static"); err != nil {
			return notes, fmt.Errorf("static route %s: %w", r.Dst, err)
		}
		now = append(now, r.Dst.String())
	}
	for _, d := range before {
		gone := true
		for _, n := range now {
			gone = gone && n != d
		}
		if gone {
			fam := "-4"
			if strings.Contains(d, ":") {
				fam = "-6"
			}
			if _, err := l.run(ctx, "ip", fam, "route", "del", d); err == nil {
				say("static route %s is removed", d)
			}
		}
	}
	if len(now) > 0 || len(before) > 0 {
		b, _ := json.Marshal(now)
		_ = writeFileAtomic(l.mgmtRecord(), b, 0o600)
	}

	// Name servers.
	if len(s.DNS)+len(s.Search) > 0 {
		path := filepath.Join(l.SysRoot, "etc", "resolv.conf")
		if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			say("the name servers are not set, because %s is a link that a different program writes", path)
		} else {
			old, _ := os.ReadFile(path)
			if text := ResolvConf(string(old), s); text != string(old) {
				if err := writeFileAtomic(path, []byte(text), 0o644); err != nil {
					return notes, fmt.Errorf("name servers: %w", err)
				}
				say("the name servers and search domains are written")
			}
		}
	}

	// The operating system's own configuration, for the next start.
	if len(s.Addrs) > 0 {
		path := filepath.Join(l.SysRoot, "etc", "network", "interfaces")
		old, err := os.ReadFile(path)
		text, ok := "", false
		if err == nil {
			text, ok = RewriteInterfaces(string(old), port, s)
		}
		switch {
		case !ok:
			say("the network configuration of the operating system does not use %s for %s. The gateway sets the management addresses again each time that it starts", path, port)
		case text != string(old):
			if _, err := os.Stat(path + ".pre-roswell"); err != nil {
				_ = os.WriteFile(path+".pre-roswell", old, 0o644)
			}
			if err := writeFileAtomic(path, []byte(text), 0o644); err != nil {
				return notes, fmt.Errorf("%s: %w", path, err)
			}
			say("%s is written for the next start", path)
		}
	}
	return notes, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return safefile.Write(path, data, mode)
}
