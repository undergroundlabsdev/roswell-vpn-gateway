// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package engine makes the machine match a configuration: routing
// instances, ports, tunnel devices, routes and one IKE daemon per outside
// instance. It runs at every commit and at every start of vgwd, and doing
// it twice changes nothing the second time.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/failoverrender"
	"roswell-vpn-gateway/internal/filterrender"
	"roswell-vpn-gateway/internal/frrrender"
	"roswell-vpn-gateway/internal/lldprender"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/netif"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/snmprender"
	"roswell-vpn-gateway/internal/syslogrender"
	"roswell-vpn-gateway/internal/vpnrender"
)

// Platform is everything the engine asks of the operating system.
type Platform interface {
	platform.Net
	platform.DataPlane
	platform.IKE
	platform.Routing
	platform.Filter
	platform.Management
	platform.Time
	platform.Diag
}

// Supervisor keeps programs running.
type Supervisor interface {
	// Ensure runs the program under the name, replacing one that runs
	// with a different command, and reports whether it (re)started it.
	Ensure(name string, argv, env []string) bool
	Stop(name string)
	Names() []string
}

// Engine applies configurations.
type Engine struct {
	P   Platform
	Sup Supervisor
	// Creds returns the credential files one IKE instance needs, by the
	// platform's kinds. Nil means no certificates are in use.
	Creds func(inst vpnrender.Instance) (map[string][]byte, error)
	// TrustedCA returns a trusted CA of the PKI as PEM, for the servers of
	// remote syslog (D319). Nil: none can be had.
	TrustedCA func(name string) ([]byte, error)
	// DiagLookup finds the addresses of a host name for the troubleshooting
	// tools (D264). Nil: the system's resolver.
	DiagLookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// Resolve gives the address in use for a peer host name. Nil means
	// no peer is configured by name.
	Resolve vpnrender.Resolver
	// CertKeys gives a certificate's key by its name in the PKI, so that
	// the peer of an ML-DSA certificate is held to ML-DSA (D346). Nil:
	// no constraint is rendered.
	CertKeys vpnrender.CertKeys
	// Cluster says who may reach the cluster channel's port, and whether
	// that is the management network while a new member is awaited. Nil,
	// or nobody: the port is closed.
	Cluster func() (from []netip.Prefix, join bool)
	// CloseWait and CloseBudget bound the wait for the peers of the
	// tunnels an apply ends (D331): per IKE SA, and in all. Zero: the
	// defaults.
	CloseWait, CloseBudget time.Duration

	fo failover
	// keep: the VPN Connections kept up (D355).
	keep keeper
}

// Dangling returns the labels the configuration uses that have no
// interface on this machine. A commit in that state is refused (D67).
func Dangling(ctx context.Context, n platform.Net, c *config.Config, st *localstate.State) ([]string, error) {
	_, missing, err := devices(ctx, n, c, st)
	return missing, err
}

// devices resolves each interface label of the configuration to the device
// that carries it here.
func devices(ctx context.Context, n platform.Net, c *config.Config, st *localstate.State) (map[string]string, []string, error) {
	ports, err := n.Ports(ctx)
	if err != nil {
		return nil, nil, err
	}
	mac := map[string]string{}
	for _, p := range ports {
		mac[p.Name] = p.MAC
	}
	dev := map[string]string{}
	var missing []string
	bad := map[string]bool{}
	for _, in := range c.Interfaces {
		ref, ok := config.ParseInterface(in.Label)
		if !ok {
			continue
		}
		// Only the Ethernet interface itself is assigned to hardware; a
		// VLAN follows its parent (SPEC §4).
		parent := ref.Parent()
		a, ok := st.Labels[parent]
		m, present := mac[a.Device]
		problem := ""
		switch {
		case !ok || a.Device == "":
			problem = parent + " (not assigned to an interface)"
		case !present:
			problem = fmt.Sprintf("%s (interface %s does not exist now)", parent, a.Device)
		case !strings.EqualFold(m, a.MAC):
			problem = fmt.Sprintf("%s (interface %s has a different MAC address: %s, recorded %s)", parent, a.Device, m, a.MAC)
		}
		if problem != "" {
			if !bad[parent] {
				missing = append(missing, problem)
			}
			bad[parent] = true
			continue
		}
		dev[parent] = a.Device
	}
	sort.Strings(missing)
	return dev, missing, nil
}

func prefixes(list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// Apply makes the machine match the configuration, which must have been
// validated. It returns what it did, in words.
func (e *Engine) Apply(ctx context.Context, c *config.Config, st *localstate.State) ([]string, error) {
	var report []string
	say := func(format string, a ...any) { report = append(report, fmt.Sprintf(format, a...)) }

	mgmt, ok := st.Management()
	if !ok {
		return nil, fmt.Errorf("the local state has no management interface")
	}
	// Devices made under the names of before D202 take their names of now,
	// so that nothing is made a second time beside them.
	if renamed, err := e.P.RenameOld(ctx); err != nil {
		return report, err
	} else {
		report = append(report, renamed...)
	}
	// The VLAN sub-interfaces of this machine (D189) are devices before
	// anything looks for them. One that cannot be made is said, and the
	// label on it is then one whose interface is gone.
	for _, v := range st.VLANs {
		if _, err := e.P.MakeVLAN(ctx, v.Parent, v.ID); err != nil {
			say("VLAN %d on %s could not be made: %v", v.ID, v.Parent, err)
		}
	}
	dev, missing, err := devices(ctx, e.P, c, st)
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("these labels have no interface on this gateway: %s. Nothing changed. Assign the labels and commit again",
			strings.Join(missing, "; "))
	}

	// The tunnels this configuration ends (a VPN Connection removed,
	// disabled, or given another peer, local address or Outside interface)
	// are closed first (D331): the packet filter still lets their peers in,
	// their ports still have their addresses and their daemons still run,
	// so the IKE delete reaches the peer and its answer comes back. A peer
	// that does not answer holds the apply only for a bounded time.
	if services, err := e.P.IKEServices(ctx); err == nil {
		e.closeEnded(ctx, c, services, e.closeWait(), e.closeBudget(), say)
	}

	// 0. The gateway's own management settings, when it has any (D174),
	// and its further management interfaces (D177).
	moreLabels, moreDevs := st.ManagementMore()
	if s := c.System; !s.Empty() || len(moreDevs) > 0 {
		if s == nil {
			s = &config.System{}
		}
		var m platform.MgmtSettings
		for i, l := range moreLabels {
			mp := platform.MgmtPort{Port: moreDevs[i]}
			for _, sp := range s.Ports {
				if sp.Label != l {
					continue
				}
				for _, a := range sp.Addresses {
					if p, err := netip.ParsePrefix(a); err == nil {
						mp.Addrs = append(mp.Addrs, p)
					}
				}
			}
			m.More = append(m.More, mp)
		}
		m.Hostname, m.Search = s.Hostname, s.DNSSearch
		// The domain (D376): only a value that validation accepts reaches
		// /etc/hosts, since the running configuration is not checked
		// again at a start.
		if config.ValidDomain(s.Domain) {
			m.Domain = s.Domain
		} else if s.Domain == "" {
			m.NoDomain = s.NoDomain
		}
		for _, a := range s.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				m.Addrs = append(m.Addrs, p)
			}
		}
		for _, g := range s.Gateways {
			if a, err := config.ParseAddr(g); err == nil {
				m.Gateways = append(m.Gateways, a)
			}
		}
		for _, r := range s.StaticRoutes {
			dst, err1 := netip.ParsePrefix(r.Destination)
			via, err2 := config.ParseAddr(r.Gateway)
			if err1 == nil && err2 == nil {
				m.Routes = append(m.Routes, platform.MgmtRoute{Dst: dst, Via: via})
			}
		}
		for _, d := range s.DNSServers {
			if a, err := config.ParseNameServer(d); err == nil {
				m.DNS = append(m.DNS, a)
			}
		}
		notes, err := e.P.ApplyManagement(ctx, mgmt.Device, m)
		for _, n := range notes {
			say("management: %s", n)
		}
		if err != nil {
			return report, fmt.Errorf("management settings: %w", err)
		}
	}

	// 0b. The time servers (D372), at every apply: none set is the
	// ntp.org pool. Only values that validation accepts reach chrony,
	// since the running configuration is not checked again at a start.
	// A failure is said and the apply goes on: the tunnels do not depend
	// on it.
	var ts platform.TimeSync
	if s := c.System; s != nil {
		ts.Off = s.NoTimeServers
		for _, t := range s.TimeServers {
			if config.ValidTimeServer(t) {
				ts.Servers = append(ts.Servers, t)
			}
		}
	}
	notes, err := e.P.ApplyTime(ctx, ts)
	for _, n := range notes {
		say("time: %s", n)
	}
	if err != nil {
		say("the time servers could not be given to chrony: %v", err)
	}

	// 0c. The time zone (D389), when the configuration names one: none
	// named leaves the zone as the system has it. As with the time
	// servers, only a name that validation accepts reaches the system,
	// and a failure is said and the apply goes on.
	if s := c.System; s != nil && config.ValidTimeZone(s.TimeZone) {
		switch changed, err := e.P.ApplyTimeZone(ctx, s.TimeZone); {
		case err != nil:
			say("the time zone could not be set: %v", err)
		case changed:
			say("time zone: %s", s.TimeZone)
		}
	}

	// 1. Routing instances.
	outsideOf := map[string]platform.Instance{}
	vrOf := map[string]platform.Instance{}
	// Each Outside interface has an outside routing instance, and so an
	// IKE daemon, of its own.
	for _, in := range c.Interfaces {
		if ref, ok := config.ParseInterface(in.Label); ok && ref.Outside {
			inst := platform.Instance{Kind: platform.Outside, Number: ref.Number}
			outsideOf[in.Label], outsideOf[ref.Parent()] = inst, inst
		}
	}
	for _, v := range c.VirtualRouters {
		if n, ok := config.VRNumber(v.Name); ok {
			vrOf[v.Name] = platform.Instance{Kind: platform.VPN, Number: n}
		}
	}
	for _, in := range outsideOf {
		if err := e.P.EnsureInstance(ctx, in); err != nil {
			return report, err
		}
	}
	for _, in := range vrOf {
		if err := e.P.EnsureInstance(ctx, in); err != nil {
			return report, err
		}
	}

	// 2. Management untouched, everything without a role held.
	// An interface has a role when its label is configured. An Ethernet
	// interface that only carries VLANs has none: it stays in the hold
	// instance, switched on, with no addresses of its own.
	assigned := map[string]bool{}
	for _, in := range c.Interfaces {
		if _, ok := config.ParseInterface(in.Label); ok {
			assigned[dev[in.Label]] = true
		}
	}
	// Further management interfaces stay where step 0 put them.
	for _, d := range moreDevs {
		assigned[d] = true
	}
	plan, err := netif.MakePlan(ctx, e.P, mgmt, assigned)
	if err != nil {
		return report, err
	}
	report = append(report, plan.Changes()...)
	if err := plan.Apply(ctx, e.P); err != nil {
		return report, err
	}
	if err := e.P.EnableForwarding(ctx, mgmt.Device); err != nil {
		return report, err
	}

	// 3. Labelled ports, then the VLANs on them and the loopbacks. VLAN
	// and loopback devices that left the configuration are removed first.
	targetOf := func(in config.Interface) platform.Instance {
		if t, isOut := outsideOf[in.Label]; isOut {
			return t
		}
		return vrOf[in.VirtualRouter]
	}
	wantMade := map[string]bool{}
	for _, lo := range c.Loopbacks {
		wantMade[e.P.LoopbackDevice(lo.ID)] = true
	}
	for _, v := range st.VLANs {
		wantMade[v.Device] = true
	}
	made, err := e.P.MadeDevices(ctx)
	if err != nil {
		return report, err
	}
	for _, name := range made {
		if !wantMade[name] {
			if err := e.P.RemoveMadeDevice(ctx, name); err != nil {
				return report, err
			}
			say("device %s removed: no longer configured", name)
		}
	}
	// The cluster addresses (D248) are put on and taken off by their own
	// daemon: setting the interfaces' addresses leaves them alone.
	foPlan := planFailover(c, dev)
	e.P.LeaveAddresses(foPlan.leave)
	for _, in := range c.Interfaces {
		if err := e.P.PlacePort(ctx, dev[in.Label], targetOf(in), prefixes(in.Addresses), in.MTU); err != nil {
			return report, fmt.Errorf("interface %s: %w", in.Label, err)
		}
		say("interface %s is %s in %s", in.Label, dev[in.Label], targetOf(in).Label())
	}
	for _, lo := range c.Loopbacks {
		if err := e.P.EnsureLoopback(ctx, lo.ID, vrOf[lo.VirtualRouter], prefixes(lo.Addresses)); err != nil {
			return report, fmt.Errorf("loopback %s: %w", lo.Label(), err)
		}
	}

	// 4. Tunnel devices: only for a Tunnel Interface that an enabled VPN
	// Connection names (D101). Unused ones are removed first.
	want := map[uint32]bool{}
	for i := range c.TunnelInterfaces {
		if c.UsedBy(c.TunnelInterfaces[i].Label()) != nil {
			want[c.TunnelInterfaces[i].ID] = true
		}
	}
	have, err := e.P.Tunnels(ctx)
	if err != nil {
		return report, err
	}
	for _, id := range have {
		if !want[id] {
			if err := e.P.RemoveTunnel(ctx, id); err != nil {
				return report, err
			}
			say("tunnel device %s removed (unused)", e.P.TunnelDevice(id))
		}
	}
	for i := range c.TunnelInterfaces {
		t := &c.TunnelInterfaces[i]
		v := c.UsedBy(t.Label())
		if v == nil {
			continue
		}
		if err := e.P.EnsureTunnel(ctx, t.ID, vrOf[t.VirtualRouter], outsideOf[v.OutsideInterface], prefixes(t.Addresses), t.MTU); err != nil {
			return report, fmt.Errorf("Tunnel Interface %s: %w", t.Label(), err)
		}
		say("Tunnel Interface %s is in %s, for VPN Connection %s on %s", t.Label(), t.VirtualRouter, v.Name, v.OutsideInterface)
	}

	// 5. Routes belong to the routing daemon (SPEC §2): the Outside
	// interfaces' gateways and the Virtual Routers' static routes. A route
	// through an unused Tunnel Interface is kept in the configuration and
	// not applied.
	names := frrrender.Names{
		Instance: func(label string) string {
			if in, ok := outsideOf[label]; ok {
				return e.P.InstanceName(in)
			}
			return e.P.InstanceName(vrOf[label])
		},
		Device: func(label string) string {
			if t := c.Tunnel(label); t != nil {
				if !want[t.ID] {
					return ""
				}
				return e.P.TunnelDevice(t.ID)
			}
			for _, lo := range c.Loopbacks {
				if lo.Label() == label {
					return e.P.LoopbackDevice(lo.ID)
				}
			}
			return dev[label]
		},
	}
	routing, skipped := frrrender.Render(c, names)
	report = append(report, skipped...)
	uses := frrrender.Protocols(c)
	changed, err := e.P.ApplyRouting(ctx, routing, platform.Protocols{BGP: uses.BGP, BFD: uses.BFD, OSPF: uses.OSPF, OSPF6: uses.OSPF6, SNMP: c.SNMP.On()})
	if c.SNMP.On() && !e.P.RoutingSNMP() {
		say("the SNMP module of the routing daemon (package frr-snmp) is not installed on this gateway. Thus SNMP does not show BGP")
	}
	if err != nil {
		return report, err
	}
	if changed {
		say("routing configuration applied")
	}
	// Routes an earlier version put into the kernel itself are removed.
	for _, in := range outsideOf {
		if err := e.P.SyncRoutes(ctx, in, nil); err != nil {
			return report, err
		}
	}
	for _, in := range vrOf {
		if err := e.P.SyncRoutes(ctx, in, nil); err != nil {
			return report, err
		}
	}

	// 5b. The packet filter (SPEC §7), before any IKE daemon starts: IKE
	// and ESP are accepted on an outside instance only from the addresses
	// of the peers configured in it (D69).
	fin := filterrender.Input{Management: mgmt.Device, ManagementMore: moreDevs}
	if c.System != nil && len(c.System.Services) > 0 {
		fin.ManagementServices = map[string][]string{}
		if list, named := c.System.Services[localstate.MgmtLabel]; named {
			fin.ManagementServices[mgmt.Device] = list
		}
		for i, l := range moreLabels {
			if list, named := c.System.Services[l]; named {
				fin.ManagementServices[moreDevs[i]] = list
			}
		}
	}
	if e.Cluster != nil {
		fin.ClusterFrom, fin.ClusterJoin = e.Cluster()
	}
	fin.Hold, fin.VPNPrefix, fin.TunnelPrefix = e.P.FilterNames()
	for _, n := range c.Management.AdminNetworks {
		if p, err := netip.ParsePrefix(n); err == nil {
			fin.AdminNetworks = append(fin.AdminNetworks, p)
		}
	}
	// Cluster addresses (D248): the daemon that moves them, and which
	// member this is for them now.
	for _, n := range foPlan.notes {
		say("%s", n)
	}
	foConf, foOn := failoverrender.Render(foPlan.in)
	if changed, err := e.P.ApplyFailover(ctx, foConf, foOn); err != nil {
		say("cluster addresses: %v", err)
	} else if changed && foOn {
		say("cluster address daemon running with the new configuration")
	} else if changed {
		say("cluster address daemon stopped")
	}
	role := RoleNone
	e.fo.Lock()
	e.fo.device, e.fo.addr = "", netip.Addr{}
	if foOn {
		first := foPlan.in.Instances[0]
		e.fo.device, e.fo.addr = first.Device, first.Addresses[0].Addr()
		role = RoleStandby
		if e.P.HasAddress(ctx, first.Device, e.fo.addr) {
			role = RoleActive
		}
	} else if c.ClusterAddresses.On() {
		// Configured, and nothing to move them: no Failover tunnel starts.
		role = RoleIdle
	}
	e.fo.role = role
	e.fo.preferred = foPlan.in.Preferred
	e.fo.Unlock()
	if role != RoleNone {
		say("cluster addresses: this member is %s", map[string]string{RoleActive: "active (it holds them)", RoleStandby: "standby", RoleIdle: "idle (it does not use them)"}[role])
	}

	// LLDP (D247): on the management interfaces and on every Ethernet
	// interface that has a label; never on a VLAN, a tunnel or the device
	// of a routing instance.
	lldpPorts := []lldprender.Port{{Device: mgmt.Device, Label: localstate.MgmtLabel}}
	for i, l := range moreLabels {
		lldpPorts = append(lldpPorts, lldprender.Port{Device: moreDevs[i], Label: l})
	}
	for _, in := range c.Interfaces {
		if ref, ok := config.ParseInterface(in.Label); ok && ref.Parent() == in.Label && dev[in.Label] != "" {
			lldpPorts = append(lldpPorts, lldprender.Port{Device: dev[in.Label], Label: in.Label})
		}
	}
	lldpConf, lldpOn := lldprender.Render(c, lldpPorts)
	if changed, err := e.P.ApplyLLDP(ctx, lldpConf, lldpOn); err != nil {
		say("LLDP: %v", err)
	} else if changed && lldpOn {
		say("LLDP daemon started with the new configuration")
	} else if changed {
		say("LLDP daemon stopped")
	}
	// SNMP (D244): the daemon runs or not, and the filter lets the
	// managers in on the management interfaces open to it.
	snmpConf, snmpOn := snmprender.Render(c)
	if changed, err := e.P.ApplySNMP(ctx, snmpConf, snmpOn); err != nil {
		say("SNMP: %v", err)
	} else if changed && snmpOn {
		say("SNMP daemon started with the new configuration")
	} else if changed {
		say("SNMP daemon stopped")
	}
	if snmpOn {
		fin.SNMPFrom = c.SNMP.ManagerNets()
	}
	// Remote syslog (D319): the daemon runs or not, with the servers'
	// trusted CAs beside its file.
	syslogConf, syslogOn := syslogrender.Render(c)
	cas := map[string][]byte{}
	for path, name := range syslogrender.CAFiles(c) {
		var pem []byte
		var err error
		if e.TrustedCA != nil {
			pem, err = e.TrustedCA(name)
		} else {
			err = errors.New("no PKI")
		}
		if err != nil {
			say("Syslog: the gateway cannot get trusted CA %q (%v). It does not send to the server that uses this CA", name, err)
			continue
		}
		cas[path] = pem
	}
	if changed, err := e.P.ApplySyslog(ctx, syslogConf, cas, syslogOn); err != nil {
		say("Syslog: %v", err)
	} else if changed && syslogOn {
		say("syslog daemon started with the new configuration")
	} else if changed {
		say("syslog daemon stopped")
	}
	for _, in := range c.Interfaces {
		if ref, ok := config.ParseInterface(in.Label); ok && !ref.Outside && dev[in.Label] != "" {
			fin.InsidePorts = append(fin.InsidePorts, dev[in.Label])
		}
	}
	var outLabels []string
	seenOut := map[platform.Instance]bool{}
	for _, in := range c.Interfaces {
		if ref, ok := config.ParseInterface(in.Label); ok && ref.Outside && !seenOut[outsideOf[in.Label]] {
			seenOut[outsideOf[in.Label]] = true
			outLabels = append(outLabels, ref.Parent())
		}
	}
	sort.Strings(outLabels)
	for _, label := range outLabels {
		o := filterrender.Outside{Label: label, Device: e.P.InstanceName(outsideOf[label])}
		for _, in := range c.Interfaces {
			if ref, ok := config.ParseInterface(in.Label); ok && ref.Outside && ref.Parent() == label && dev[in.Label] != "" {
				o.Ports = append(o.Ports, dev[in.Label])
			}
		}
		for i := range c.VPNConnections {
			v := &c.VPNConnections[i]
			ref, ok := config.ParseInterface(v.OutsideInterface)
			if !v.IsEnabled() || !ok || ref.Parent() != label {
				continue
			}
			// IKE and ESP are taken from every address of the peer (D300).
			for _, peer := range c.Peers(v) {
				if a, err := config.ParseAddr(peer); err == nil {
					o.Peers = append(o.Peers, a)
				} else if e.Resolve != nil {
					local, _ := config.ParseAddr(v.LocalAddress)
					if a, ok := e.Resolve(peer, local.Is4()); ok {
						o.Peers = append(o.Peers, a)
					}
				}
			}
		}
		if a, ok := foPlan.from[label]; ok {
			o.VRRPFrom = []netip.Addr{a}
		}
		fin.Outside = append(fin.Outside, o)
	}
	// NAT rules: a rule on a Tunnel Interface that no enabled VPN
	// Connection uses is kept in the configuration and not applied.
	deviceOf := func(label string) string {
		if t := c.Tunnel(label); t != nil {
			if !want[t.ID] {
				return ""
			}
			return e.P.TunnelDevice(t.ID)
		}
		return dev[label]
	}
	for _, v := range c.VirtualRouters {
		for _, pn := range c.NATOf(v.Name) {
			n := pn.NATRule
			d := deviceOf(n.Interface)
			if d == "" {
				say("NAT rule %s of %s not applied: %s is not in use", n.Name, v.Name, n.Interface)
				continue
			}
			real, err1 := netip.ParsePrefix(n.Real)
			if err1 != nil {
				continue
			}
			r := filterrender.NAT{Name: v.Name + " " + n.Name, Device: d, Real: real}
			switch n.Type {
			case config.NATStatic:
				seen, err := netip.ParsePrefix(n.SeenAs)
				if err != nil {
					continue
				}
				r.SeenAs, r.Peer = seen, n.NATSide() == config.NATPeer
			case config.NATPort:
				a, err := config.ParseAddr(n.SeenAs)
				if err != nil {
					continue
				}
				r.Port, r.SeenAs = true, netip.PrefixFrom(a, a.BitLen())
				r.Zone = vrOf[v.Name].Number
				for _, in := range c.Interfaces {
					if in.VirtualRouter == v.Name && dev[in.Label] != "" && dev[in.Label] != d {
						r.Inside = append(r.Inside, dev[in.Label])
					}
				}
				for i := range c.TunnelInterfaces {
					t := &c.TunnelInterfaces[i]
					if t.VirtualRouter == v.Name && want[t.ID] && e.P.TunnelDevice(t.ID) != d {
						r.Inside = append(r.Inside, e.P.TunnelDevice(t.ID))
					}
				}
			}
			fin.NAT = append(fin.NAT, r)
		}
	}
	if changed, err := e.P.ApplyFilter(ctx, filterrender.Render(fin)); err != nil {
		return report, err
	} else if changed {
		say("packet filter applied")
	}

	// 6. One IKE daemon per outside instance that has a VPN Connection.
	// A Failover tunnel is up only on the member that holds the cluster
	// addresses (D248): the other does not load it, and closes it if it
	// had it.
	waits := map[string][]string{}
	insts, err := vpnrender.RenderFor(c, e.Resolve, e.CertKeys, func(v *config.VPNConnection) bool {
		if role == RoleActive || !c.Failover(v) {
			return false
		}
		if ref, ok := config.ParseInterface(v.OutsideInterface); ok {
			waits[ref.Parent()] = append(waits[ref.Parent()], v.Name)
		}
		say("VPN Connection %s is on standby, because this member does not hold the cluster addresses", v.Name)
		return true
	})
	if err != nil {
		return report, err
	}
	running := map[string]bool{}
	kept := map[string][]string{}
	// What was loaded is kept up from now on (D355), also when the apply
	// fails further on.
	defer func() { e.setStarts(kept) }()
	for _, inst := range insts {
		out := outsideOf[inst.Outside]
		for _, u := range inst.Unresolved {
			say("VPN Connection %s did not start, because the host name of its peer has no address yet. It starts when the name resolves", u)
		}
		if len(inst.Connections) == 0 {
			continue
		}
		running[out.Label()] = true
		var creds map[string][]byte
		if e.Creds != nil {
			if creds, err = e.Creds(inst); err != nil {
				return report, fmt.Errorf("credentials for %s: %w", inst.Outside, err)
			}
		}
		// The daemon is limited to the devices of its own instance.
		var ports []string
		for _, in := range c.Interfaces {
			if ref, ok := config.ParseInterface(in.Label); ok && ref.Outside && ref.Parent() == inst.Outside {
				ports = append(ports, dev[in.Label])
			}
		}
		sort.Strings(ports)
		restart, err := e.P.WriteIKE(ctx, out, ports, inst.Swanctl, creds)
		if err != nil {
			return report, err
		}
		started, restarted, err := e.P.StartIKE(ctx, out, restart)
		if err != nil {
			return report, err
		}
		if started {
			say("IKE daemon for %s started", inst.Outside)
		} else if restarted {
			// The daemon reads its settings, among them the interfaces
			// it may use, only when it starts.
			say("IKE daemon for %s restarted: its settings changed", inst.Outside)
		}
		// What the configuration ends that the daemon still has: a peer
		// told of a delete above may have started again at once, while the
		// daemon still had the old configuration (D331).
		before := e.endedSAs(ctx, c, out)
		msg, err := e.P.LoadIKE(ctx, out)
		if err != nil {
			return report, fmt.Errorf("load the VPN configuration of %s: %w: %s", inst.Outside, err, strings.TrimSpace(msg))
		}
		say("%s: %d VPN Connection(s) loaded: %s", inst.Outside, len(inst.Connections), strings.Join(inst.Connections, ", "))
		if len(inst.Starts) > 0 {
			kept[out.Label()] = inst.Starts
		}
		for _, name := range waits[inst.Outside] {
			_ = e.P.TerminateIKE(ctx, out, name)
		}
		// Such an IKE SA is closed now, without waiting: the filter may no
		// longer let the answer in. The daemon may have closed it itself
		// at the load; the report names that too (D339).
		closed := e.closeEnded(ctx, c, []string{out.Label()}, 0, 0, say)
		e.sayClosedAtLoad(ctx, out, before, closed, say)
	}
	services, err := e.P.IKEServices(ctx)
	if err != nil {
		return report, err
	}
	for _, label := range services {
		if !running[label] {
			if err := e.P.StopIKE(ctx, label); err != nil {
				return report, err
			}
			say("IKE daemon for %s stopped: no VPN Connection uses it", strings.TrimPrefix(label, "VR-"))
		}
	}

	// 7. Routing instances that left the configuration. By now nothing is
	// in them: their ports are held and their devices removed. The ones
	// every gateway has from the install on stay.
	keep := map[platform.Instance]bool{}
	for _, in := range netif.Installed {
		keep[in] = true
	}
	for _, in := range outsideOf {
		keep[in] = true
	}
	for _, in := range vrOf {
		keep[in] = true
	}
	have2, err := e.P.Instances(ctx)
	if err != nil {
		return report, err
	}
	for _, in := range have2 {
		if keep[in] {
			continue
		}
		if err := e.P.RemoveInstance(ctx, in); err != nil {
			say("routing instance %s kept: %v", in.Label(), err)
			continue
		}
		// Its device is deleted (D347); so is one that an earlier release
		// kept until the next boot (D343).
		say("routing instance %s removed: no longer configured", in.Label())
	}
	return report, nil
}

// Status returns each IKE daemon's own listing of its tunnels.
func (e *Engine) Status(ctx context.Context, c *config.Config) string {
	var b strings.Builder
	insts, err := vpnrender.Render(c, e.Resolve)
	if err != nil {
		return err.Error()
	}
	for _, inst := range insts {
		ref, _ := config.ParseInterface(inst.Outside)
		n := ref.Number
		fmt.Fprintf(&b, "== %s: %d VPN Connection(s)\n", inst.Outside, len(inst.Connections))
		for _, u := range inst.Unresolved {
			fmt.Fprintf(&b, "   %s: the host name of its peer does not resolve yet\n", u)
		}
		if len(inst.Connections) == 0 {
			continue
		}
		out, err := e.P.IKEStatus(ctx, platform.Instance{Kind: platform.Outside, Number: n})
		if err != nil {
			fmt.Fprintf(&b, "   %v\n", err)
		}
		if strings.TrimSpace(out) == "" {
			out = "   no tunnel is up\n"
		}
		b.WriteString(out)
	}
	if b.Len() == 0 {
		return "no Outside interface is configured\n"
	}
	return b.String()
}
