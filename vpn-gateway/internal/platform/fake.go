// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
)

// Fake is an in-memory backend for tests and for the contract suite. It
// records every change in Log, in order.
type Fake struct {
	mu         sync.Mutex
	PortList   []Port
	Routes     []DefaultRoute
	Have       map[Instance]bool
	Isolated   bool
	Hardened   bool
	BootProg   string
	Areas      []SwapArea
	FilterText string
	Protocols  Protocols
	BGPJSON    string
	OSPFJSON   [2]string
	// OSPFReports is keyed by "instance v2|v3 what".
	OSPFReports map[string]string
	RoutesJSON  [2]string
	BFDJSON     string
	// BGPRoutesJSON is keyed by "instance family neighbor kind".
	BGPRoutesJSON map[string]string
	// Troubleshooting (D261): what the tools answer, and the capture kept.
	DiagOut      string // Ping and Traceroute
	NeighborJSON string
	LinksJSON    string
	RouteJSON    string
	RouteErr     error
	IKELogText   string
	JournalText  string
	CaptureKept  []byte
	// SNMP is the SNMP daemon's file as last applied, and whether it runs.
	// Failover is the cluster address daemon's file as last applied and
	// whether it runs; Held the cluster addresses this gateway holds.
	Failover   string
	FailoverOn bool
	Held       map[netip.Addr]bool
	// LLDP is the LLDP daemon's file as last applied, whether it runs, and
	// what it reports of its neighbors.
	LLDP     string
	LLDPOn   bool
	LLDPJSON string
	// NoRoutingSNMP: the routing daemon's SNMP module is not installed.
	NoRoutingSNMP bool
	SNMP          string
	SNMPOn        bool
	Syslog        string
	SyslogCAs     map[string][]byte
	SyslogOn      bool
	// BGPCleared are the calls of BGPClear: "instance neighbor what".
	BGPCleared []string
	Made       map[string]string
	IKERun     map[string]bool // outside instance labels with a daemon service
	IKEAlgs    map[string]bool
	// IKEStatusText is what every daemon answers when asked for its tunnels.
	IKEStatusText string
	IKECreds      []string
	Routing       string
	Tun           map[uint32]string
	RouteSet      map[Instance][]Route
	IKEConf       map[Instance]string
	Encrypted     map[string]bool
	Log           []string
	FailOn        string // a Log entry that fails instead of happening
	// Mgmt is what ApplyManagement was last given; MgmtNow what
	// ManagementNow answers.
	Mgmt, MgmtNow MgmtSettings
	HostInfo      FakeHost
}

// NewFake returns an empty fake.
func NewFake() *Fake { return &Fake{Have: map[Instance]bool{}} }

func (f *Fake) do(entry string) error {
	if f.FailOn != "" && f.FailOn == entry {
		return fmt.Errorf("fake: %s failed", entry)
	}
	f.Log = append(f.Log, entry)
	return nil
}

// Ports implements Net.
func (f *Fake) Ports(context.Context) ([]Port, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Port, len(f.PortList))
	copy(out, f.PortList)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// DefaultRoutes implements Net.
func (f *Fake) DefaultRoutes(context.Context) ([]DefaultRoute, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]DefaultRoute(nil), f.Routes...), nil
}

// Instances implements Net.
func (f *Fake) Instances(context.Context) ([]Instance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Instance
	for in := range f.Have {
		out = append(out, in)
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
func (f *Fake) EnsureInstance(_ context.Context, in Instance) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := in.Valid(); err != nil {
		return err
	}
	if f.Have[in] {
		return nil
	}
	if err := f.do("instance " + in.Label()); err != nil {
		return err
	}
	f.Have[in] = true
	return nil
}

// HoldPort implements Net.
func (f *Fake) HoldPort(_ context.Context, port string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	hold := Instance{Kind: Hold}
	if !f.Have[hold] {
		return fmt.Errorf("hold instance does not exist")
	}
	for i := range f.PortList {
		p := &f.PortList[i]
		if p.Name != port {
			continue
		}
		if p.In != nil && *p.In == hold && p.AdminUp && len(p.Addrs) == 0 {
			return nil
		}
		if err := f.do("hold " + port); err != nil {
			return err
		}
		p.InDefault, p.In, p.AdminUp, p.Addrs, p.DefaultRoute = false, &hold, true, nil, false
		return nil
	}
	return fmt.Errorf("no port %s", port)
}

// IsolateManagement implements Net.
func (f *Fake) IsolateManagement(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Isolated {
		return nil
	}
	if err := f.do("isolate management"); err != nil {
		return err
	}
	f.Isolated = true
	return nil
}

// FakeHost is a Host with fixed answers.
type FakeHost struct {
	ID, Version, Architecture string
	Memory, Disk              uint64
	Root                      bool
}

func (h FakeHost) OSRelease() (string, string, error) { return h.ID, h.Version, nil }
func (h FakeHost) Arch() string                       { return h.Architecture }
func (h FakeHost) MemoryBytes() (uint64, error)       { return h.Memory, nil }
func (h FakeHost) FreeDiskBytes() (uint64, error)     { return h.Disk, nil }
func (h FakeHost) IsRoot() bool                       { return h.Root }

// HardenMemory implements System.
func (f *Fake) HardenMemory(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Hardened {
		return nil
	}
	if err := f.do("harden memory"); err != nil {
		return err
	}
	f.Hardened = true
	return nil
}

// ProtectProcess implements System.
func (f *Fake) ProtectProcess() error { return nil }

// StartAtBoot implements System.
func (f *Fake) StartAtBoot(_ context.Context, program string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.BootProg == program {
		return false, nil
	}
	if err := f.do("start at boot " + program); err != nil {
		return false, err
	}
	f.BootProg = program
	return true, nil
}

// StartNow implements System.
func (f *Fake) StartNow(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.BootProg == "" {
		return fmt.Errorf("nothing registered to start")
	}
	return f.do("start now")
}

// NoStartAtBoot implements System.
func (f *Fake) NoStartAtBoot(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.BootProg == "" {
		return nil
	}
	if err := f.do("no start at boot"); err != nil {
		return err
	}
	f.BootProg = ""
	return nil
}

// Reboot implements System.
func (f *Fake) Reboot(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.do("reboot")
}

// SwapAreas implements Swap.
func (f *Fake) SwapAreas(context.Context) ([]SwapArea, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]SwapArea(nil), f.Areas...), nil
}

// TakeOverSwap implements Swap.
func (f *Fake) TakeOverSwap(_ context.Context, a SwapArea) (SwapRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a.Device == "" {
		return SwapRecord{}, fmt.Errorf("cannot encrypt %s", a.Source)
	}
	if err := f.do("take over swap " + a.Source); err != nil {
		return SwapRecord{}, err
	}
	return SwapRecord{Device: a.Device, Source: a.Source, UUID: "fake-uuid"}, nil
}

// DisableSwap implements Swap.
func (f *Fake) DisableSwap(_ context.Context, a SwapArea) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.do("disable swap " + a.Source)
}

// EncryptSwap implements Swap.
func (f *Fake) EncryptSwap(_ context.Context, r SwapRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Encrypted[r.Device] {
		return nil
	}
	if err := f.do("encrypt swap " + r.Device); err != nil {
		return err
	}
	if f.Encrypted == nil {
		f.Encrypted = map[string]bool{}
	}
	f.Encrypted[r.Device] = true
	return nil
}

// RestoreSwap implements Swap.
func (f *Fake) RestoreSwap(_ context.Context, r SwapRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.Encrypted, r.Device)
	return f.do("restore swap " + r.Device)
}

// EnableForwarding implements DataPlane.
func (f *Fake) EnableForwarding(context.Context, string) error { return nil }

// PlacePort implements DataPlane.
func (f *Fake) PlacePort(_ context.Context, port string, in Instance, addrs []netip.Prefix, _ int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.Have[in] {
		return fmt.Errorf("instance %s does not exist", in.Label())
	}
	for i := range f.PortList {
		p := &f.PortList[i]
		if p.Name != port {
			continue
		}
		same := p.In != nil && *p.In == in && len(p.Addrs) == len(addrs)
		for j := 0; same && j < len(addrs); j++ {
			same = p.Addrs[j] == addrs[j]
		}
		if same {
			return nil
		}
		if err := f.do(fmt.Sprintf("place %s in %s %v", port, in.Label(), addrs)); err != nil {
			return err
		}
		in := in
		p.InDefault, p.In, p.AdminUp, p.Addrs = false, &in, true, append([]netip.Prefix(nil), addrs...)
		return nil
	}
	return fmt.Errorf("no port %s", port)
}

// EnsureTunnel implements DataPlane.
func (f *Fake) EnsureTunnel(_ context.Context, id uint32, vr, outside Instance, addrs []netip.Prefix, _ int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := fmt.Sprintf("%s via %s %v", vr.Label(), outside.Label(), addrs)
	if f.Tun[id] == want {
		return nil
	}
	if err := f.do(fmt.Sprintf("tunnel %d in %s", id, want)); err != nil {
		return err
	}
	if f.Tun == nil {
		f.Tun = map[uint32]string{}
	}
	f.Tun[id] = want
	return nil
}

// Tunnels implements DataPlane.
func (f *Fake) Tunnels(context.Context) ([]uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []uint32
	for id := range f.Tun {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// RemoveTunnel implements DataPlane.
func (f *Fake) RemoveTunnel(_ context.Context, id uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.Tun[id]; !ok {
		return nil
	}
	delete(f.Tun, id)
	return f.do(fmt.Sprintf("remove tunnel %d", id))
}

// TunnelDevice implements DataPlane.
func (f *Fake) TunnelDevice(id uint32) string { return fmt.Sprintf("TUN-%04d", id) }

// SyncRoutes implements DataPlane.
func (f *Fake) SyncRoutes(_ context.Context, in Instance, routes []Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if fmt.Sprint(f.RouteSet[in]) == fmt.Sprint(routes) {
		return nil
	}
	if err := f.do(fmt.Sprintf("routes %s: %d", in.Label(), len(routes))); err != nil {
		return err
	}
	if f.RouteSet == nil {
		f.RouteSet = map[Instance][]Route{}
	}
	f.RouteSet[in] = append([]Route(nil), routes...)
	return nil
}

// WriteIKE implements IKE.
func (f *Fake) WriteIKE(_ context.Context, out Instance, ports []string, swanctl string, creds map[string][]byte) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.IKEConf == nil {
		f.IKEConf = map[Instance]string{}
	}
	names := make([]string, 0, len(creds))
	for n := range creds {
		names = append(names, n)
	}
	sort.Strings(names)
	f.IKECreds = names
	old, had := f.IKEConf[out]
	f.IKEConf[out] = fmt.Sprint(ports) + "\n" + swanctl
	restart := had && !strings.HasPrefix(old, fmt.Sprint(ports)+"\n")
	return restart, f.do("write ike " + out.Label())
}

// StartIKE implements IKE.
func (f *Fake) StartIKE(_ context.Context, out Instance, restart bool) (bool, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.IKERun == nil {
		f.IKERun = map[string]bool{}
	}
	had := f.IKERun[out.Label()]
	f.IKERun[out.Label()] = true
	switch {
	case !had:
		return true, false, f.do("start ike " + out.Label())
	case restart:
		return false, true, f.do("restart ike " + out.Label())
	}
	return false, false, nil
}

// StopIKE implements IKE.
func (f *Fake) StopIKE(_ context.Context, label string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.IKERun, label)
	return f.do("stop ike " + label)
}

// IKEServices implements IKE.
func (f *Fake) IKEServices(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var labels []string
	for l := range f.IKERun {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	return labels, nil
}

// LoadIKE implements IKE.
func (f *Fake) LoadIKE(_ context.Context, out Instance) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return "loaded", f.do("load ike " + out.Label())
}

// IKEAlgorithms implements IKE.
func (f *Fake) IKEAlgorithms(context.Context) (map[string]bool, error) { return f.IKEAlgs, nil }

// IKEStatus implements IKE.
func (f *Fake) IKEStatus(_ context.Context, out Instance) (string, error) {
	if f.IKEStatusText != "" {
		return f.IKEStatusText, nil
	}
	return "no tunnels in " + out.Label(), nil
}

// InstanceName implements Routing.
func (f *Fake) InstanceName(in Instance) string { return in.Label() }

// ApplyFailover implements Routing.
func (f *Fake) ApplyFailover(_ context.Context, conf string, on bool) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	changed := f.Failover != conf || f.FailoverOn != on
	f.Failover, f.FailoverOn = conf, on
	return changed, nil
}

// ReleaseFailover implements Routing.
func (f *Fake) ReleaseFailover(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Held = nil
	return f.do("release the cluster addresses")
}

// HasAddress implements Routing: Held says which cluster addresses this
// gateway holds.
func (f *Fake) HasAddress(_ context.Context, _ string, addr netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Held[addr]
}

// LeaveAddresses implements Routing.
func (f *Fake) LeaveAddresses(map[string][]netip.Prefix) {}

// TerminateIKE implements IKE.
func (f *Fake) TerminateIKE(_ context.Context, out Instance, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.do("terminate " + name + " in " + out.Label())
}

// ApplyLLDP implements Routing.
func (f *Fake) ApplyLLDP(_ context.Context, conf string, on bool) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	changed := f.LLDP != conf || f.LLDPOn != on
	f.LLDP, f.LLDPOn = conf, on
	return changed, nil
}

// LLDPNeighbors implements Routing.
func (f *Fake) LLDPNeighbors(context.Context) (string, error) { return f.LLDPJSON, nil }

// RoutingSNMP implements Routing.
func (f *Fake) RoutingSNMP() bool { return !f.NoRoutingSNMP }

// ApplySNMP implements Routing.
func (f *Fake) ApplySNMP(_ context.Context, conf string, on bool) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	changed := f.SNMP != conf || f.SNMPOn != on
	f.SNMP, f.SNMPOn = conf, on
	return changed, nil
}

// ApplySyslog implements Routing.
func (f *Fake) ApplySyslog(_ context.Context, conf string, cas map[string][]byte, on bool) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	changed := f.Syslog != conf || f.SyslogOn != on
	f.Syslog, f.SyslogCAs, f.SyslogOn = conf, cas, on
	return changed, nil
}

// ApplyRouting implements Routing.
func (f *Fake) ApplyRouting(_ context.Context, conf string, use Protocols) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Protocols = use
	if f.Routing == conf {
		return false, nil
	}
	if err := f.do("apply routing"); err != nil {
		return false, err
	}
	f.Routing = conf
	return true, nil
}

func (f *Fake) made(name, want string) error {
	if f.Made[name] == want {
		return nil
	}
	if err := f.do("device " + name + " " + want); err != nil {
		return err
	}
	if f.Made == nil {
		f.Made = map[string]string{}
	}
	f.Made[name] = want
	return nil
}

// MakeVLAN implements DataPlane.
func (f *Fake) MakeVLAN(_ context.Context, port string, vlan int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := f.VLANDevice(port, vlan)
	for _, p := range f.PortList {
		if p.Name == name {
			return name, nil
		}
	}
	for _, p := range f.PortList {
		if p.Name == port && p.Parent == "" {
			f.PortList = append(f.PortList, Port{Name: name, MAC: p.MAC, Parent: port, VLAN: vlan, InDefault: true})
			return name, f.made(name, "a VLAN device")
		}
	}
	return "", fmt.Errorf("%s is not a physical Ethernet port", port)
}

// VLANDevice implements DataPlane.
func (f *Fake) VLANDevice(port string, vlan int) string { return fmt.Sprintf("%s.%d", port, vlan) }

// EnsureLoopback implements DataPlane.
func (f *Fake) EnsureLoopback(_ context.Context, id uint32, in Instance, addrs []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.made(f.LoopbackDevice(id), fmt.Sprintf("in %s %v", in.Label(), addrs))
}

// LoopbackDevice implements DataPlane.
func (f *Fake) LoopbackDevice(id uint32) string { return fmt.Sprintf("LO-%04d", id) }

// RenameOld implements DataPlane.
func (f *Fake) RenameOld(context.Context) ([]string, error) { return nil, nil }

// MadeDevices implements DataPlane.
func (f *Fake) MadeDevices(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for n := range f.Made {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// RemoveMadeDevice implements DataPlane.
func (f *Fake) RemoveMadeDevice(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.Made[name]; !ok {
		return fmt.Errorf("%s was not made by the product", name)
	}
	delete(f.Made, name)
	return f.do("remove device " + name)
}

// RemoveInstance implements Net.
func (f *Fake) RemoveInstance(_ context.Context, in Instance) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.Have[in] {
		return nil
	}
	for _, p := range f.PortList {
		if p.In != nil && *p.In == in {
			return fmt.Errorf("%s still holds %s", in.Label(), p.Name)
		}
	}
	if err := f.do("remove instance " + in.Label()); err != nil {
		return err
	}
	delete(f.Have, in)
	return nil
}

// ApplyFilter implements Filter.
func (f *Fake) ApplyFilter(_ context.Context, ruleset string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.FilterText == ruleset {
		return false, nil
	}
	if err := f.do("apply filter"); err != nil {
		return false, err
	}
	f.FilterText = ruleset
	return true, nil
}

// BGPSummary implements Routing.
func (f *Fake) BGPSummary(context.Context) (string, error) { return f.BGPJSON, nil }

// BGPNeighborRoutes implements Routing.
func (f *Fake) BGPNeighborRoutes(_ context.Context, instance, family string, neighbor netip.Addr, kind string) (string, error) {
	return f.BGPRoutesJSON[instance+" "+family+" "+neighbor.String()+" "+kind], nil
}

// BGPClear implements Routing.
func (f *Fake) BGPClear(_ context.Context, instance string, neighbor netip.Addr, what string) error {
	f.BGPCleared = append(f.BGPCleared, instance+" "+neighbor.String()+" "+what)
	return nil
}

// BGPTable implements Routing.
func (f *Fake) BGPTable(_ context.Context, instance, family string) (string, error) {
	return f.BGPRoutesJSON[instance+" "+family+" table"], nil
}

// BGPDetailRoutes implements Routing.
func (f *Fake) BGPDetailRoutes(_ context.Context, instance, family string) (string, error) {
	return f.BGPRoutesJSON[instance+" "+family+" detail-routes"], nil
}

// BGPNeighborDetail implements Routing.
func (f *Fake) BGPNeighborDetail(_ context.Context, instance string, neighbor netip.Addr) (string, error) {
	return f.BGPRoutesJSON[instance+" "+neighbor.String()+" detail"], nil
}

// RoutingTables implements Routing.
func (f *Fake) RoutingTables(context.Context) (string, string, error) {
	return f.RoutesJSON[0], f.RoutesJSON[1], nil
}

// BFDPeers implements Routing.
func (f *Fake) BFDPeers(context.Context) (string, error) { return f.BFDJSON, nil }

// OSPFReport implements Routing.
func (f *Fake) OSPFReport(_ context.Context, instance string, v3 bool, what string) (string, error) {
	return f.OSPFReports[instance+" "+map[bool]string{false: "v2", true: "v3"}[v3]+" "+what], nil
}

// OSPFNeighbors implements Routing.
func (f *Fake) OSPFNeighbors(context.Context) (string, string, error) {
	return f.OSPFJSON[0], f.OSPFJSON[1], nil
}

// FilterListing implements Filter.
func (f *Fake) FilterListing(context.Context) (string, error) { return f.FilterText, nil }

// FilterNames implements Filter.
func (f *Fake) FilterNames() (string, string, string) { return "VR-HOLD", "VR-*", "TUN-*" }

// ApplyManagement implements Management.
func (f *Fake) ApplyManagement(_ context.Context, port string, s MgmtSettings) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.do("management on " + port); err != nil {
		return nil, err
	}
	f.Mgmt = s
	return []string{"management settings applied"}, nil
}

// ManagementNow implements Management.
func (f *Fake) ManagementNow(context.Context, string) (MgmtSettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.MgmtNow, nil
}

// Ping implements Diag.
func (f *Fake) Ping(_ context.Context, vrf string, target, source netip.Addr, count, size int, noFragment bool) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cmd := fmt.Sprintf("ping vrf=%q %s from=%s count=%d size=%d df=%v", vrf, target, addrOrNone(source), count, size, noFragment)
	f.Log = append(f.Log, cmd)
	return cmd, f.DiagOut, nil
}

// Traceroute implements Diag.
func (f *Fake) Traceroute(_ context.Context, vrf string, target, source netip.Addr, icmp bool) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cmd := fmt.Sprintf("traceroute vrf=%q %s from=%s icmp=%v", vrf, target, addrOrNone(source), icmp)
	f.Log = append(f.Log, cmd)
	return cmd, f.DiagOut, nil
}

func addrOrNone(a netip.Addr) string {
	if !a.IsValid() {
		return "any"
	}
	return a.String()
}

// NeighborTable implements Diag.
func (f *Fake) NeighborTable(context.Context) (string, error) { return f.NeighborJSON, nil }

// LinkCounters implements Diag.
func (f *Fake) LinkCounters(context.Context) (string, error) { return f.LinksJSON, nil }

// RouteGet implements Diag.
func (f *Fake) RouteGet(_ context.Context, vrf string, target, source netip.Addr) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Log = append(f.Log, fmt.Sprintf("route get vrf=%q %s from=%s", vrf, target, addrOrNone(source)))
	return f.RouteJSON, f.RouteErr
}

// IKELog implements Diag.
func (f *Fake) IKELog(_ context.Context, out Instance, lines int) (string, error) {
	return f.IKELogText, nil
}

// Journal implements Diag.
func (f *Fake) Journal(_ context.Context, units []string, lines int) (string, error) {
	return f.JournalText, nil
}

// Capture implements Diag.
func (f *Fake) Capture(_ context.Context, device, filter string, packets, seconds int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Log = append(f.Log, fmt.Sprintf("capture %s filter=%q packets=%d seconds=%d", device, filter, packets, seconds))
	f.CaptureKept = []byte("pcap of " + device)
	return "2 packets captured", nil
}

// CaptureText implements Diag.
func (f *Fake) CaptureText(context.Context, int) (string, error) { return f.DiagOut, nil }

// CaptureData implements Diag.
func (f *Fake) CaptureData() ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.CaptureKept == nil {
		return nil, fmt.Errorf("there is no capture")
	}
	return f.CaptureKept, nil
}

// CaptureDelete implements Diag.
func (f *Fake) CaptureDelete() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.CaptureKept = nil
	return nil
}
