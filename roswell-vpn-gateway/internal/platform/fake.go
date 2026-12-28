// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Fake is an in-memory backend for tests and for the contract suite. It
// records every change in Log, in order.
type Fake struct {
	mu       sync.Mutex
	PortList []Port
	Routes   []DefaultRoute
	Have     map[Instance]bool
	// Kept: devices that releases 1.9.2 to 1.10.0 kept, empty and switched
	// off, after their instance left the configuration (D343).
	Kept       map[Instance]bool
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
	// SAs are each IKE daemon's IKE SAs, by outside instance label (D331).
	// Unanswered: the peers of these VPN Connections do not answer a
	// delete. Restarts: the peers of these start a new IKE SA as soon as
	// one is closed, as long as the daemon has the connection loaded.
	// LoadCloses: the daemon itself closes the IKE SAs of these VPN
	// Connections when a load leaves them out (D339).
	SAs map[string][]IKESA
	// Initiated is called, without the lock, for each InitiateIKE.
	Initiated  func(label, name string)
	Unanswered map[string]bool
	Restarts   map[string]bool
	LoadCloses map[string]bool
	loadedIKE  map[string]string
	lastSA     uint32
	IKECreds   []string
	// IKECredData: the credentials WriteIKE was last given, by name.
	IKECredData map[string][]byte
	Routing     string
	Tun         map[uint32]string
	RouteSet    map[Instance][]Route
	IKEConf     map[Instance]string
	Encrypted   map[string]bool
	Log         []string
	FailOn      string // a Log entry that fails instead of happening
	// Mgmt is what ApplyManagement was last given; MgmtNow what
	// ManagementNow answers.
	Mgmt, MgmtNow MgmtSettings
	// Time is what ApplyTime was last given; TimeSet says that it was
	// given at all (D372).
	Time    TimeSync
	TimeSet bool
	// TimeZone is what ApplyTimeZone was last given (D389).
	TimeZone string
	HostInfo FakeHost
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
	for in := range f.Kept {
		if !f.Have[in] {
			out = append(out, in)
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
func (f *Fake) EnsureInstance(_ context.Context, in Instance) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := in.Valid(); err != nil {
		return err
	}
	if f.Have[in] {
		return nil
	}
	if f.Kept[in] {
		// The device an earlier release kept, with its table (D343).
		if err := f.do("instance " + in.Label() + " again"); err != nil {
			return err
		}
		delete(f.Kept, in)
		f.Have[in] = true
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
	SSH                       string // why it cannot be set
}

func (h FakeHost) OSRelease() (string, string, error) { return h.ID, h.Version, nil }
func (h FakeHost) Arch() string                       { return h.Architecture }
func (h FakeHost) MemoryBytes() (uint64, error)       { return h.Memory, nil }
func (h FakeHost) FreeDiskBytes() (uint64, error)     { return h.Disk, nil }
func (h FakeHost) IsRoot() bool                       { return h.Root }
func (h FakeHost) SSHReady(context.Context) error {
	if h.SSH != "" {
		return errors.New(h.SSH)
	}
	return nil
}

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
	if f.Encrypted == nil {
		f.Encrypted = map[string]bool{}
	}
	f.Encrypted[a.Device] = true
	return SwapRecord{Device: a.Device, Source: a.Source, UUID: "fake-uuid", Name: "roswell-swap"}, nil
}

// DisableSwap implements Swap.
func (f *Fake) DisableSwap(_ context.Context, a SwapArea) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.do("disable swap " + a.Source)
}

// EnsureSwap implements Swap.
func (f *Fake) EnsureSwap(_ context.Context, r SwapRecord) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return false, nil
}

// SwapOn implements Swap.
func (f *Fake) SwapOn(r SwapRecord) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Encrypted[r.Device]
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
	f.IKECredData = map[string][]byte{}
	for n, b := range creds {
		f.IKECredData[n] = append([]byte(nil), b...)
	}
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
	// A daemon that stops takes its SAs with it.
	delete(f.SAs, label)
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
	if f.loadedIKE == nil {
		f.loadedIKE = map[string]string{}
	}
	label := out.Label()
	f.loadedIKE[label] = f.IKEConf[out]
	// The daemon closes the IKE SAs of a connection it unloads when that
	// connection starts by itself (strongSwan's start action "start").
	var left []IKESA
	for _, sa := range f.SAs[label] {
		if f.LoadCloses[sa.Name] && !regexp.MustCompile(`(?m)^\s*`+regexp.QuoteMeta(sa.Name)+` \{`).MatchString(f.loadedIKE[label]) {
			f.Log = append(f.Log, fmt.Sprintf("daemon closes IKE_SA #%d %s in %s at the load", sa.ID, sa.Name, label))
			continue
		}
		left = append(left, sa)
	}
	if f.SAs != nil {
		f.SAs[label] = left
	}
	return "loaded", f.do("load ike " + label)
}

// InitiateIKE implements IKE: it is recorded; Initiated, when set, says
// what comes of it (an IKE SA added to SAs, or nothing).
func (f *Fake) InitiateIKE(_ context.Context, out Instance, name string) error {
	f.mu.Lock()
	initiated := f.Initiated
	err := f.do("initiate " + name + " in " + out.Label())
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if initiated != nil {
		initiated(out.Label(), name)
	}
	return nil
}

// IKESAs implements IKE.
func (f *Fake) IKESAs(_ context.Context, out Instance) ([]IKESA, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]IKESA(nil), f.SAs[out.Label()]...), nil
}

// CloseIKESA implements IKE: the peer of a VPN Connection in Unanswered
// keeps it waiting the whole time; any other answers at once.
func (f *Fake) CloseIKESA(ctx context.Context, out Instance, id uint32, wait time.Duration) (bool, error) {
	f.mu.Lock()
	label := out.Label()
	var sa IKESA
	found := false
	for _, s := range f.SAs[label] {
		if s.ID == id {
			sa, found = s, true
		}
	}
	unanswered := found && f.Unanswered[sa.Name]
	f.mu.Unlock()
	if !found {
		return false, nil
	}
	if unanswered && wait > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	entry := fmt.Sprintf("close IKE_SA #%d %s in %s", id, sa.Name, label)
	forced := wait <= 0 || unanswered
	switch {
	case wait <= 0:
		entry += " at once"
	case unanswered:
		entry += fmt.Sprintf(": no answer in %v, forced", wait)
	}
	if err := f.do(entry); err != nil {
		return false, err
	}
	var left []IKESA
	for _, s := range f.SAs[label] {
		if s.ID != id {
			left = append(left, s)
		}
	}
	// A peer that starts again when told, while the daemon still has the
	// connection, gets a new IKE SA.
	if f.Restarts[sa.Name] && regexp.MustCompile(`(?m)^\s*`+regexp.QuoteMeta(sa.Name)+` \{`).MatchString(f.loadedIKE[label]) {
		f.lastSA++
		n := sa
		n.ID = 1000 + f.lastSA
		left = append(left, n)
	}
	f.SAs[label] = left
	return forced, nil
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
	if !f.Have[in] && !f.Kept[in] {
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
	delete(f.Kept, in)
	delete(f.RouteSet, in)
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

// ApplyTimeZone implements Time.
func (f *Fake) ApplyTimeZone(_ context.Context, zone string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.FailOn == "time zone" {
		return false, fmt.Errorf("fake: time zone failed")
	}
	changed := f.TimeZone != zone
	f.TimeZone = zone
	return changed, nil
}

// ApplyTime implements Time.
func (f *Fake) ApplyTime(_ context.Context, t TimeSync) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.FailOn == "time" {
		return nil, fmt.Errorf("fake: time failed")
	}
	// As on Linux: the same again changes nothing.
	if f.TimeSet && f.Time.Off == t.Off && slices.Equal(f.Time.Servers, t.Servers) {
		return nil, nil
	}
	f.Log = append(f.Log, "time")
	f.Time, f.TimeSet = t, true
	return []string{"time servers applied"}, nil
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
