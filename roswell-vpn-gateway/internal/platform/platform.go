// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package platform is the one place that knows the operating system
// (SPEC §2.1 rule 1). Everything else speaks of ports and routing instances
// in neutral terms; the backend chooses device names, table numbers and
// kernel settings and never asks its callers for them (rule 2).
package platform

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// Kind is the kind of a routing instance (SPEC §4, D93). The default
// routing instance, which holds only the management interface, is not one of
// them: it is never created or changed by the product.
type Kind int

const (
	// Outside holds one Outside interface; IKE and ESP end there.
	Outside Kind = iota + 1
	// VPN holds Tunnel Interfaces, Inside interfaces and loopbacks.
	VPN
	// Hold is the single parking place for ports that have no role yet.
	Hold
)

func (k Kind) String() string {
	switch k {
	case Outside:
		return "outside"
	case VPN:
		return "vpn"
	case Hold:
		return "hold"
	}
	return fmt.Sprintf("kind(%d)", int(k))
}

// Instance names a routing instance without any operating-system term.
// Number is 1-based for Outside and VPN and unused for Hold.
type Instance struct {
	Kind   Kind
	Number int
}

// Limits of the numbering (SPEC §4): two digits for Outside, up to 4,200,000
// for VPN Virtual Routers.
const (
	MaxOutside = 998
	MaxVPN     = 4200000
)

// Valid reports whether the instance can exist.
func (i Instance) Valid() error {
	switch i.Kind {
	case Outside:
		if i.Number < 1 || i.Number > MaxOutside {
			return fmt.Errorf("outside instance number %d is not in the range 1-%d", i.Number, MaxOutside)
		}
	case VPN:
		if i.Number < 1 || i.Number > MaxVPN {
			return fmt.Errorf("Virtual Router number %d is not in the range 1-%d", i.Number, MaxVPN)
		}
	case Hold:
		if i.Number != 0 {
			return fmt.Errorf("the hold instance has no number")
		}
	default:
		return fmt.Errorf("unknown instance kind %d", int(i.Kind))
	}
	return nil
}

// Label is the name shown to the admin: VR-OUT-01, VR-01, VR-HOLD (D41, D42).
func (i Instance) Label() string {
	switch i.Kind {
	case Outside:
		return fmt.Sprintf("VR-OUT-%04d", i.Number)
	case VPN:
		return fmt.Sprintf("VR-%02d", i.Number)
	case Hold:
		return "VR-HOLD"
	}
	return "?"
}

// Port is a physical Ethernet interface as the operating system reports it.
// Wireless, virtual and software devices are never ports.
type Port struct {
	Name  string // device name, never changed by the product (D38)
	Index int    // the operating system's interface index; the ports are listed in its order
	// Parent and VLAN are set on a VLAN sub-interface the product made on
	// an Ethernet port (D189): the port's name and the VLAN number.
	Parent string
	VLAN   int
	MAC    string
	Driver string
	// Speed is what the card says its link runs at, in Mbit/s, and Duplex
	// "full", "half" or "unknown"; 0 and "" when the card does not say
	// (a virtual card, or no link). The product shows them and sets
	// neither (D247).
	Speed   int
	Duplex  string
	AdminUp bool // switched on
	LinkUp  bool // switched on and reporting link (what "ip link" shows as UP)
	// InDefault is true while the port is in the default routing instance.
	InDefault bool
	// In is the instance holding the port; nil when InDefault, or when it
	// sits in an instance the product does not know.
	In    *Instance
	Addrs []netip.Prefix
	// DefaultRoute is true when a default route of the default routing
	// instance leaves through this port.
	DefaultRoute bool
}

// DefaultRoute is a default route of the default routing instance.
type DefaultRoute struct {
	Port    string
	Gateway netip.Addr // invalid when the route has no gateway
	V6      bool
}

// uniqueDefaultRoutes keeps the first of default routes that leave through
// the same port by the same gateway: the kernel can hold the same one at
// two metrics, when a DHCP client that takes the router's announcements
// itself (dhcpcd) and the kernel's own handling of them each add it. They
// are one route to whoever reads the list (D357).
func uniqueDefaultRoutes(in []DefaultRoute) []DefaultRoute {
	var out []DefaultRoute
	for _, d := range in {
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// Net is the kernel networking a gateway needs for interface placement.
// Every method is idempotent: doing it twice gives the same result.
type Net interface {
	// Ports lists the physical Ethernet interfaces.
	Ports(ctx context.Context) ([]Port, error)
	// DefaultRoutes lists the default routes of the default routing instance.
	DefaultRoutes(ctx context.Context) ([]DefaultRoute, error)
	// Instances lists the product's routing instances that exist.
	Instances(ctx context.Context) ([]Instance, error)
	// EnsureInstance creates the instance if it is missing, with a route
	// that stops lookups from falling through to the default instance, and
	// switches it on.
	EnsureInstance(ctx context.Context, in Instance) error
	// RemoveInstance deletes an instance that holds no interface. One that
	// still holds any is refused: its interfaces would fall into the
	// default routing instance, beside management. A device that releases
	// 1.9.2 to 1.10.0 kept, empty and switched off, after its instance left
	// the configuration (D343) is an instance here: Instances lists it,
	// RemoveInstance deletes it, EnsureInstance takes it again (D347).
	RemoveInstance(ctx context.Context, in Instance) error
	// HoldPort parks a port: IPv6 off first, addresses removed, then into
	// the hold instance, then link up (INSTALL §3.3; the order matters, D85).
	HoldPort(ctx context.Context, port string) error
	// IsolateManagement makes services listening in the default routing
	// instance unreachable from every other instance (D85).
	IsolateManagement(ctx context.Context) error
}

// Host is what the installer needs to know about the machine.
type Host interface {
	// OSRelease returns the ID and VERSION_ID of the operating system.
	OSRelease() (id, versionID string, err error)
	Arch() string
	MemoryBytes() (uint64, error)
	// FreeDiskBytes is the free space where the product stores its data.
	FreeDiskBytes() (uint64, error)
	IsRoot() bool
	// SSHReady says why SSH could not be set to take keys alone (D362), or nil.
	SSHReady(ctx context.Context) error
}

// System is what the product asks of the operating system outside
// networking.
type System interface {
	// HardenMemory closes the ordinary ways one process's memory leaks to
	// another or to disk: core dumps and debugging by non-root (D98).
	HardenMemory(ctx context.Context) error
	// ProtectProcess applies the same to the calling process itself.
	ProtectProcess() error
	// StartAtBoot makes the init system start the given program, and only
	// that program, at every boot (SPEC §2.1 rule 4). It is idempotent and
	// reports whether it changed anything.
	StartAtBoot(ctx context.Context, program string) (changed bool, err error)
	// StartNow starts the program registered with StartAtBoot, if it is
	// not running.
	StartNow(ctx context.Context) error
	// NoStartAtBoot undoes StartAtBoot. It does not stop a running program.
	NoStartAtBoot(ctx context.Context) error
	// Reboot restarts the machine. It returns once the request is made.
	Reboot(ctx context.Context) error
}

// SwapArea is a swap area the operating system is configured to use.
type SwapArea struct {
	Source string // as the operating system names it in its configuration
	// Device is a name for the area that stays the same when its content
	// is replaced; empty when the area cannot be encrypted in place.
	Device string
	// Reason says why Device is empty.
	Reason string
}

// SwapRecord is what is kept, on this machine only, about a swap area the
// product encrypts, so that its lines can be written again at an upgrade
// and it can be given back if the conversion is undone.
type SwapRecord struct {
	Device string `json:"device"`
	Source string `json:"source"`           // the configuration entry taken over
	Name   string `json:"name,omitempty"`   // its device mapper name; empty before D327: roswell-swap
	UUID   string `json:"uuid,omitempty"`   // of the original swap area
	Resume string `json:"resume,omitempty"` // earlier hibernation setting
}

// Swap keeps what is written to swap unreadable after a restart (D98):
// the operating system's init system opens each area with a new random key
// at every boot (D327).
type Swap interface {
	// SwapAreas lists the configured swap areas.
	SwapAreas(ctx context.Context) ([]SwapArea, error)
	// TakeOverSwap replaces the area's plain swap by encrypted swap, now
	// and at every boot, and returns the record to keep.
	TakeOverSwap(ctx context.Context, a SwapArea) (SwapRecord, error)
	// DisableSwap switches an area off for good.
	DisableSwap(ctx context.Context, a SwapArea) error
	// EnsureSwap writes what makes the init system open the area at boot
	// where it is missing (a gateway converted before D327), and reports
	// whether it wrote anything. The swap in use is left as it is.
	EnsureSwap(ctx context.Context, r SwapRecord) (bool, error)
	// SwapOn reports whether the area is in use as encrypted swap.
	SwapOn(r SwapRecord) bool
	// RestoreSwap gives the area back to the operating system as it was.
	RestoreSwap(ctx context.Context, r SwapRecord) error
}

// Route is a route in a routing instance.
type Route struct {
	Dst     netip.Prefix
	Via     netip.Addr // invalid: directly through Device
	Device  string     // empty with Discard
	Discard bool
	Metric  int
}

// DataPlane is the kernel networking a commit applies (SPEC §2).
// Every method is idempotent.
type DataPlane interface {
	// EnableForwarding lets the gateway route between its data
	// interfaces, without changing how the management interface behaves.
	EnableForwarding(ctx context.Context, mgmtPort string) error
	// PlacePort puts a port into an instance with exactly these addresses
	// and switches it on.
	PlacePort(ctx context.Context, port string, in Instance, addrs []netip.Prefix, mtu int) error
	// EnsureTunnel makes the tunnel device of a Tunnel Interface: a member
	// of its VPN Virtual Router, with its encrypted side looked up in the
	// outside instance of its VPN Connection (D93, D102).
	EnsureTunnel(ctx context.Context, id uint32, vr, outside Instance, addrs []netip.Prefix, mtu int) error
	// Tunnels lists the tunnel devices that exist.
	Tunnels(ctx context.Context) ([]uint32, error)
	// RemoveTunnel deletes a tunnel device; a missing one is not an error.
	RemoveTunnel(ctx context.Context, id uint32) error
	// TunnelDevice is the device name of a tunnel, for routes.
	TunnelDevice(id uint32) string
	// RenameOld gives the devices the product made under the names of
	// before D202 (VR-OUT-01, TUN-01, LO-01) their names of now
	// (VR-OUT-0001, TUN-0001, LO-0001). What is in them and what they
	// carry is not touched. It returns what it renamed, in words.
	RenameOld(ctx context.Context) ([]string, error)
	// MakeVLAN makes the device of a VLAN on a port if it is not there, and
	// does nothing else to it: where it is and what addresses it has is
	// then set like those of a port. It returns the device's name.
	MakeVLAN(ctx context.Context, port string, vlan int) (string, error)
	// VLANDevice is the device name of a VLAN on a port.
	VLANDevice(port string, vlan int) string
	// EnsureLoopback makes a loopback interface in an instance.
	EnsureLoopback(ctx context.Context, id uint32, in Instance, addrs []netip.Prefix) error
	// LoopbackDevice is the device name of a loopback.
	LoopbackDevice(id uint32) string
	// MadeDevices lists the VLAN and loopback devices the product made.
	MadeDevices(ctx context.Context) ([]string, error)
	// RemoveMadeDevice deletes one of them; anything else is refused.
	RemoveMadeDevice(ctx context.Context, name string) error
	// SyncRoutes makes the instance hold exactly these routes of the
	// product's own; routes from anything else are left alone.
	SyncRoutes(ctx context.Context, in Instance, routes []Route) error
}

// Kinds of credential handed to an IKE daemon.
const (
	CredCert = "x509"    // end-entity certificates
	CredKey  = "private" // private keys
	CredCA   = "x509ca"  // trusted CA certificates
	CredCRL  = "x509crl" // certificate revocation lists
)

// IKE runs one IKE daemon per outside instance (D47).
type IKE interface {
	// TerminateIKE closes a VPN Connection's tunnel, if it has one.
	TerminateIKE(ctx context.Context, outside Instance, name string) error
	// IKESAs lists the IKE SAs of the daemon of an outside instance.
	IKESAs(ctx context.Context, outside Instance) ([]IKESA, error)
	// CloseIKESA deletes one IKE SA, with its CHILD SAs, by the daemon's
	// number for it (D331). The daemon sends the peer a delete and waits
	// up to wait for the answer, then removes the SA without one; with
	// wait 0 it sends the delete and removes the SA at once. forced reports
	// that the answer did not come or was not waited for. An SA that is
	// gone already is no error.
	CloseIKESA(ctx context.Context, outside Instance, id uint32, wait time.Duration) (forced bool, err error)
	// InitiateIKE asks the daemon to start a VPN Connection's tunnel: its
	// CHILD SA, in the IKE SA it has or in a new one (D355). It does not
	// wait for the peer: the daemon goes on with it.
	InitiateIKE(ctx context.Context, outside Instance, name string) error
	// WriteIKE writes the daemon's settings and its VPN configuration.
	// ports are the devices of the instance: the daemon is limited to them.
	// creds are the certificates, keys, CA certificates and revocation
	// lists it may have, by kind and file name (CredCert + "/gw.pem");
	// any other credential it had before is removed.
	// It reports whether the daemon's own settings changed: those are read
	// only when it starts, so a running daemon must then be restarted.
	WriteIKE(ctx context.Context, outside Instance, ports []string, swanctl string, creds map[string][]byte) (restart bool, err error)
	// StartIKE has the operating system's service manager run the daemon
	// inside its instance, as a service of its own that outlives vgwd
	// (D267). A daemon that runs already is left alone, unless restart is
	// set or its service changed. It reports which of the two it did.
	StartIKE(ctx context.Context, outside Instance, restart bool) (started, restarted bool, err error)
	// StopIKE stops the daemon of the outside instance with this label
	// and removes its service and its files, which hold keys (D274).
	StopIKE(ctx context.Context, label string) error
	// IKEServices lists the labels of the outside instances that have a
	// daemon service, or files of one.
	IKEServices(ctx context.Context) ([]string, error)
	// LoadIKE gives the running daemon the configuration last written and
	// returns what it said.
	LoadIKE(ctx context.Context, outside Instance) (string, error)
	// IKEAlgorithms is what the installed IKE daemon can negotiate, by
	// strongSwan's names (AES_CBC, ECP_384, ML_KEM_768). Empty while no
	// daemon runs: a running one is asked.
	IKEAlgorithms(ctx context.Context) (map[string]bool, error)
	// IKEStatus returns the daemon's own listing of its tunnels.
	IKEStatus(ctx context.Context, outside Instance) (string, error)
}

// Routing runs the routing daemon, which owns every route the product
// configures (SPEC §2).
type Routing interface {
	// InstanceName is the routing daemon's name for a routing instance.
	InstanceName(in Instance) string
	// ApplyRouting gives the routing daemon this configuration, starting
	// it if it is not running. Routes it no longer names are withdrawn.
	// It reports whether anything changed.
	// Only the protocols named run.
	ApplyRouting(ctx context.Context, conf string, use Protocols) (changed bool, err error)
	// BGPSummary returns the routing daemon's own report of its BGP
	// sessions in every routing instance, as JSON; empty when BGP is
	// not running.
	BGPSummary(ctx context.Context) (string, error)
	// OSPFNeighbors returns the routing daemon's own reports of its OSPF
	// neighbors in every routing instance, as JSON: OSPFv2 and OSPFv3.
	// Each is empty when that protocol is not running.
	OSPFNeighbors(ctx context.Context) (v2, v3 string, err error)
	// OSPFReport returns one of the routing daemon's own reports about
	// OSPF in a routing instance, as JSON (D232): what is one of the
	// OSPFReport constants; v3 asks OSPFv3. Empty when that version does
	// not run.
	OSPFReport(ctx context.Context, instance string, v3 bool, what string) (string, error)
	// BGPNeighborRoutes returns the routing daemon's own report, as JSON,
	// of the routes exchanged with one BGP neighbor in one address family
	// (ipv4 or ipv6) of a routing instance. Kind is one of BGPAccepted,
	// BGPReceived, BGPFiltered, BGPSent and BGPCounts.
	BGPNeighborRoutes(ctx context.Context, instance, family string, neighbor netip.Addr, kind string) (string, error)
	// BGPTable returns the routing daemon's own report, as JSON, of the
	// whole BGP table of one address family of a routing instance, and
	// BGPNeighborDetail that of one neighbor in full (D226).
	BGPTable(ctx context.Context, instance, family string) (string, error)
	// BGPDetailRoutes is the routing daemon's detail-routes report of a
	// routing instance and address family, as JSON (D256).
	BGPDetailRoutes(ctx context.Context, instance, family string) (string, error)
	BGPNeighborDetail(ctx context.Context, instance string, neighbor netip.Addr) (string, error)
	// BGPClear acts on the session with one neighbor (D228): BGPClearIn
	// asks for its routes again, BGPClearOut sends ours again, both
	// without dropping the session; BGPClearSession resets it.
	BGPClear(ctx context.Context, instance string, neighbor netip.Addr, what string) error
	// RoutingTables returns the routing daemon's own reports of the IPv4
	// and the IPv6 routes of every routing instance, as JSON.
	RoutingTables(ctx context.Context) (v4, v6 string, err error)
	// BFDPeers returns the routing daemon's own report of its BFD
	// sessions, as JSON; empty when BFD does not run.
	BFDPeers(ctx context.Context) (string, error)
}

// Protocols are the routing protocols a configuration needs.
type Protocols struct {
	BGP, BFD, OSPF, OSPF6 bool
	// SNMP: the routing daemon's own SNMP module is loaded in the BGP and
	// OSPF daemons and joined to the SNMP daemon (D246), when it is
	// installed. It shows what that module shows, and nothing more.
	SNMP bool
}

// Filter is the packet filter that protects the gateway itself (SPEC §7).
type Filter interface {
	// RoutingSNMP reports whether the routing daemon's SNMP module is
	// installed on this gateway.
	RoutingSNMP() bool
	// ApplyFailover gives the daemon that moves the cluster addresses this
	// configuration and runs it, or stops it (D248). HasAddress reports
	// whether a device carries an address now. LeaveAddresses names the
	// addresses, by device, that are not this gateway's to set or remove:
	// the cluster addresses, which that daemon puts on and takes off.
	ApplyFailover(ctx context.Context, conf string, on bool) (changed bool, err error)
	// ReleaseFailover makes this member give the cluster addresses up: the
	// other takes them, and this one waits again.
	ReleaseFailover(ctx context.Context) error
	HasAddress(ctx context.Context, device string, addr netip.Addr) bool
	LeaveAddresses(byDevice map[string][]netip.Prefix)
	// ApplyLLDP gives the LLDP daemon this configuration and runs it, or,
	// with on false, stops it and keeps it from starting (D247).
	// LLDPNeighbors returns the daemon's own report of the neighbors it
	// has heard, as JSON; empty while it does not run.
	ApplyLLDP(ctx context.Context, conf string, on bool) (changed bool, err error)
	LLDPNeighbors(ctx context.Context) (string, error)
	// ApplySNMP gives the SNMP daemon this configuration and runs it, or,
	// with on false, stops it and keeps it from starting (D244). It
	// reports whether anything changed.
	ApplySNMP(ctx context.Context, conf string, on bool) (changed bool, err error)
	// ApplySyslog gives the syslog daemon this file and the servers'
	// trusted CAs (PEM, by the paths the file names) and has it run, or,
	// off, stops it (D319).
	ApplySyslog(ctx context.Context, conf string, cas map[string][]byte, on bool) (changed bool, err error)
	// ApplyFilter puts the ruleset in force, replacing the product's
	// earlier one in one step. A ruleset the kernel would refuse changes
	// nothing. It reports whether anything changed.
	ApplyFilter(ctx context.Context, ruleset string) (changed bool, err error)
	// FilterListing returns the ruleset in force as the kernel reports
	// it, with its counters.
	FilterListing(ctx context.Context) (string, error)
	// FilterNames gives the renderer the device names it needs.
	FilterNames() (hold, vpnPattern, tunnelPattern string)
}

// Diag is what troubleshooting asks (D261). vrf is the name of a routing
// instance as InstanceName gives it, or "" for the default one. A source
// address that is not valid means: the system chooses.
type Diag interface {
	// Ping and Traceroute run the tool and return the command as it would
	// be typed, and what the tool wrote.
	Ping(ctx context.Context, vrf string, target, source netip.Addr, count, size int, noFragment bool) (command, output string, err error)
	Traceroute(ctx context.Context, vrf string, target, source netip.Addr, icmp bool) (command, output string, err error)
	// NeighborTable is the kernel's ARP and neighbor discovery table, and
	// LinkCounters its interfaces with their counters, both as JSON.
	NeighborTable(ctx context.Context) (string, error)
	LinkCounters(ctx context.Context) (string, error)
	// RouteGet asks the kernel which route a packet to target would take
	// (JSON). When there is none, the error says so in the kernel's words.
	RouteGet(ctx context.Context, vrf string, target, source netip.Addr) (string, error)
	// IKELog returns the last lines the IKE daemon of an Outside
	// interface logged, oldest first.
	IKELog(ctx context.Context, outside Instance, lines int) (string, error)
	// Journal is the last lines of the system journal of the given
	// services, oldest first, one per line as "<time> <host> <name>[pid]:
	// <message>" (D319).
	Journal(ctx context.Context, units []string, lines int) (string, error)
	// Capture records packets of a device until it has that many or the
	// time is over, and keeps them as the one capture file; it returns
	// what the tool said. CaptureText decodes the first packets of the
	// file, CaptureData is the file, CaptureDelete removes it.
	Capture(ctx context.Context, device, filter string, packets, seconds int) (string, error)
	CaptureText(ctx context.Context, packets int) (string, error)
	CaptureData() ([]byte, error)
	CaptureDelete() error
}

// Paths is the table of locations for one platform (rule 5).
type Paths struct {
	StateDir string // local, never synchronised
	Socket   string // vgwd's control socket
}

// Reports of OSPFReport.
const (
	OSPFInstance   = "instance"
	OSPFNeighbor   = "neighbor"
	OSPFInterface  = "interface"
	OSPFDatabase   = "database"
	OSPFRouteTable = "route"
)

// What BGPClear does.
const (
	BGPClearIn      = "in"
	BGPClearOut     = "out"
	BGPClearSession = "session"
)

// Kinds of report of BGPNeighborRoutes.
const (
	BGPAccepted = "routes"            // received and accepted
	BGPReceived = "received-routes"   // received, before any route map
	BGPFiltered = "filtered-routes"   // received and refused by the inbound policy, as the routing daemon lists them (D254)
	BGPCounts   = "prefix-counts"     // the routing daemon's count of the neighbor's prefixes, by state (D255)
	BGPSent     = "advertised-routes" // sent, after any route map
)
