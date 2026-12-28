// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package config is the gateway's configuration as an admin writes it
// (SPEC §4, §5): labelled interfaces, Virtual Routers, Tunnel Interfaces,
// crypto profiles and VPN Connections. It holds no operating-system term:
// device names live in the local state, and table numbers and kernel
// settings are the platform layer's (SPEC §2.1 rule 2).
//
// This is the configuration of a standalone gateway. The per-member parts
// of a cluster (SPEC §8) are added with the cluster milestone.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"roswell-vpn-gateway/internal/bgpopt"
	"roswell-vpn-gateway/internal/label"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"roswell-vpn-gateway/internal/model"
)

// SchemaVersion of the configuration file.
const SchemaVersion = 1

// Config is the whole configuration.
type Config struct {
	SchemaVersion    int                  `yaml:"schema_version"`
	Interfaces       []Interface          `yaml:"interfaces,omitempty"`
	VirtualRouters   []VirtualRouter      `yaml:"virtual_routers,omitempty"`
	TunnelInterfaces []TunnelInterface    `yaml:"tunnel_interfaces,omitempty"`
	Loopbacks        []Loopback           `yaml:"loopbacks,omitempty"`
	IKEProfiles      []model.IKEProfile   `yaml:"ike_profiles,omitempty"`
	IPsecProfiles    []model.IPsecProfile `yaml:"ipsec_profiles,omitempty"`
	VPNConnections   []VPNConnection      `yaml:"vpn_connections,omitempty"`
	Addresses        []Address            `yaml:"addresses,omitempty"`
	Tags             []Tag                `yaml:"tags,omitempty"`
	PrefixLists      []PrefixList         `yaml:"prefix_lists,omitempty"`
	RouteMaps        []RouteMap           `yaml:"route_maps,omitempty"`
	// ClusterAddresses: addresses that move between the members, for
	// Failover tunnels (D248).
	ClusterAddresses *ClusterAddresses `yaml:"cluster_addresses,omitempty"`
	// LLDP: which switch and port each interface is plugged into (D247).
	LLDP *LLDP `yaml:"lldp,omitempty"`
	// SNMP: read-only monitoring over SNMP version 3 (D244).
	SNMP *SNMP `yaml:"snmp,omitempty"`
	// Syslog: the log sent to servers (D319).
	Syslog *Syslog `yaml:"syslog,omitempty"`
	// Backups: encrypted bundles uploaded on a schedule (D320).
	Backups *Backups `yaml:"backups,omitempty"`
	// Alerts: email and webhook messages about events (D375).
	Alerts *Alerts `yaml:"alerts,omitempty"`
	// Updates: the schedule of the updates of the operating system (D374).
	Updates *UpdateSchedule `yaml:"updates,omitempty"`
	// AdminAuth: where admins are known beside the gateway's own accounts (D279).
	AdminAuth *AdminAuth `yaml:"admin_authentication,omitempty"`
	// LoginNotice is the notice about authorized use on the login page
	// (D222), the same on every member of a cluster (D239). Nil: the one
	// that comes with the product. Empty: none is shown.
	LoginNotice *string `yaml:"login_notice,omitempty"`
	// LoginImages are the login page's own pictures (D241): "background"
	// and "logo", each named by the SHA-256 of its content. The files are
	// kept beside the configuration and fetched from the other member.
	// One that is absent: the picture that comes with the product.
	LoginImages map[string]string `yaml:"login_images,omitempty"`
	// Lists that only BGP has, for the rules of route maps (D227).
	ASPathLists    []ASPathList    `yaml:"as_path_lists,omitempty"`
	CommunityLists []CommunityList `yaml:"community_lists,omitempty"`
	// BGPPeerProfiles hold settings that several BGP neighbors share, in
	// any Virtual Router; BFDProfiles the timers of BFD sessions (D214).
	BGPPeerProfiles []BGPPeerProfile `yaml:"bgp_peer_profiles,omitempty"`
	BFDProfiles     []BFDProfile     `yaml:"bfd_profiles,omitempty"`
	Management      Management       `yaml:"management,omitempty"`
	// System is this gateway's own management settings (D174); in the file
	// it is in the gateway's section.
	System *System `yaml:"-"`
	// Web is this gateway's own certificates for its web interface (D346);
	// in the file it is in the gateway's section. Nil: the gateway's own,
	// made at install, and no ML-DSA one.
	Web *WebCertificates `yaml:"-"`

	// A configuration read from a file with a section per gateway (D164)
	// is one gateway's view of it: origin is the whole file, gateway and
	// gatewayName whose view this is. Written out, the view goes back
	// into the whole. Without an origin it is a file of before, with no
	// sections.
	origin      *Shared
	gateway     string
	gatewayName string
	// peerAddrs: the other member's own addresses, by interface (D248).
	peerAddrs map[string][]string

	// Of a candidate on its way through a change (D363), and never in the
	// file: the revision it had when it was read, and whether a secret was
	// typed into it.
	Base  int  `yaml:"-"`
	Typed bool `yaml:"-"`
	// Lost says what the change took out beside what was asked.
	Lost []string `yaml:"-"`
}

// Management is what the gateway allows on its management interface.
type Management struct {
	// AdminNetworks may reach the web interface and SSH. Empty: any
	// address that can reach the management interface.
	AdminNetworks []string `yaml:"admin_networks,omitempty"`
}

// Interface is a labelled Ethernet interface: Outside (OUT-nn) or Inside
// (IN-nn), or a VLAN on one of them (OUT-nn.vlan, IN-nn.vlan). Which device
// carries a label is local state (D38); a VLAN follows its parent's label.
type Interface struct {
	Label string `yaml:"label"`
	// VirtualRouter holds an Inside interface. An Outside interface is
	// always alone in its own outside routing instance and has none.
	VirtualRouter string   `yaml:"virtual_router,omitempty"`
	Addresses     []string `yaml:"addresses,omitempty"` // any number, IPv4 and IPv6 (D103)
	// Gateways are the next hops towards the peers, on an Outside
	// interface: at most one per address family.
	Gateways []string `yaml:"gateways,omitempty"`
	MTU      int      `yaml:"mtu,omitempty"`
	Comment  string   `yaml:"comment,omitempty"`
	// Tags group and find interfaces in a long list (D203).
	Tags []string `yaml:"tags,omitempty"`
}

// VirtualRouter is a VPN Virtual Router (VR-nn): Tunnel Interfaces, Inside
// interfaces and their routes (D93).
type VirtualRouter struct {
	Name         string        `yaml:"name"`
	StaticRoutes []StaticRoute `yaml:"static_routes,omitempty"`
	// NAT is where the rules were kept before D164. A rule read here is
	// moved to its VPN Connection; one that cannot be moved stays and is
	// refused at commit.
	NAT  []NATRule `yaml:"nat,omitempty"`
	BGP  *BGP      `yaml:"bgp,omitempty"`
	OSPF *OSPF     `yaml:"ospf,omitempty"`
	// Tags group and find Virtual Routers in a long list (D203).
	Tags    []string `yaml:"tags,omitempty"`
	Comment string   `yaml:"comment,omitempty"`
}

// Address is a named address object (SPEC §5, swanctl-tui §6.13): one host,
// one network, or one host name. A VPN Connection may name it as its peer
// address (a host or a host name) or in its Proxy IDs (a host or a
// network); changing the object then changes every VPN Connection that
// names it.
type Address struct {
	Name    string   `yaml:"name"`
	Value   string   `yaml:"value"`
	Comment string   `yaml:"comment,omitempty"`
	Tags    []string `yaml:"tags,omitempty"`
}

// Kinds of address object.
const (
	AddressHost    = "host"    // 192.0.2.5, 2001:db8::5
	AddressNetwork = "network" // 10.1.0.0/16, 2001:db8:10::/48
	AddressName    = "name"    // vpn.example.net
)

// Kind says what the object's value is; empty when it is none of the three.
func (a Address) Kind() string {
	if _, err := ParseAddr(a.Value); err == nil {
		return AddressHost
	}
	if _, err := netip.ParsePrefix(a.Value); err == nil {
		return AddressNetwork
	}
	if IsHostName(a.Value) {
		return AddressName
	}
	return ""
}

// TagColors are the colours a tag may have.
var TagColors = []string{"red", "orange", "yellow", "green", "cyan", "blue", "purple", "gray"}

// Tag is a label for grouping and finding objects. It is never part of
// what the gateway does.
type Tag struct {
	Name    string `yaml:"name"`
	Color   string `yaml:"color"`
	Comment string `yaml:"comment,omitempty"`
}

// Address returns the named address object, or nil.
func (c *Config) Address(name string) *Address {
	for i := range c.Addresses {
		if c.Addresses[i].Name == name {
			return &c.Addresses[i]
		}
	}
	return nil
}

// Tag returns the named tag, or nil.
func (c *Config) Tag(name string) *Tag {
	for i := range c.Tags {
		if c.Tags[i].Name == name {
			return &c.Tags[i]
		}
	}
	return nil
}

// Peer returns a peer address as an address or a host name: the value of
// the address object it names, or what is written.
func (c *Config) Peer(name string) string {
	if a := c.Address(name); a != nil {
		return a.Value
	}
	return name
}

// Peers returns the peer addresses of a VPN Connection, each as Peer does.
func (c *Config) Peers(v *VPNConnection) []string {
	out := make([]string, 0, len(v.PeerAddresses))
	for _, p := range v.PeerAddresses {
		out = append(out, c.Peer(p))
	}
	return out
}

// Resolved returns a copy of a VPN Connection in which every address object
// is replaced by its value: what the VPN is made from.
func (c *Config) Resolved(v *VPNConnection) *VPNConnection {
	out := *v
	out.PeerAddresses = c.Peers(v)
	out.ProxyIDLocal, out.ProxyIDRemote = c.Proxies(v.ProxyIDLocal), c.Proxies(v.ProxyIDRemote)
	return &out
}

// Proxies returns Proxy IDs as networks: for each entry the value of the
// address object it names, a host as a network of one address, or what is
// written.
func (c *Config) Proxies(list []string) []string {
	out := make([]string, 0, len(list))
	for _, s := range list {
		if a := c.Address(s); a != nil {
			s = a.Value
			if ip, err := ParseAddr(s); err == nil {
				s = netip.PrefixFrom(ip, ip.BitLen()).String()
			}
		}
		out = append(out, s)
	}
	return out
}

// Actions of a prefix list entry and of a route map rule.
const (
	Permit = "permit"
	Deny   = "deny"
)

// PrefixList is a named list of networks (SPEC §6). A route map rule
// matches routes against it. Entries are tried in order and the first that
// fits decides; a network that fits none is not in the list. One list may
// hold IPv4 and IPv6 networks.
type PrefixList struct {
	Name    string        `yaml:"name"`
	Entries []PrefixEntry `yaml:"entries"`
	Comment string        `yaml:"comment,omitempty"`
}

// PrefixEntry is one line of a prefix list. Without GE and LE it fits the
// network exactly; with them it fits the networks inside Prefix whose
// length is between the two.
type PrefixEntry struct {
	Action string `yaml:"action,omitempty"` // permit (the default) | deny
	Prefix string `yaml:"prefix"`
	GE     int    `yaml:"ge,omitempty"`
	LE     int    `yaml:"le,omitempty"`
}

// IsDeny reports whether the entry takes its networks out of the list.
func (e PrefixEntry) IsDeny() bool { return e.Action == Deny }

// RouteMap is a named route policy (SPEC §6): rules tried in order, the
// first that matches decides. A route that matches no rule is refused.
type RouteMap struct {
	Name    string         `yaml:"name"`
	Rules   []RouteMapRule `yaml:"rules"`
	Comment string         `yaml:"comment,omitempty"`
}

// RouteMapRule accepts or refuses the routes it matches, and may change
// the ones it accepts.
type RouteMapRule struct {
	Action string `yaml:"action,omitempty"` // permit (the default) | deny
	// PrefixList names the networks the rule is about. Blank: every route.
	PrefixList string `yaml:"match_prefix_list,omitempty"`
	// LocalPreference (BGP): the higher one wins among routes to the same
	// network. 0: not set.
	LocalPreference uint32 `yaml:"set_local_preference,omitempty"`
	// Metric: BGP's MED or OSPF's cost of the route; the lower one wins.
	// Nil: not set.
	Metric *uint32 `yaml:"set_metric,omitempty"`
	// Prepend (BGP) adds AS numbers to the path, which makes the route
	// less preferred by whoever receives it.
	Prepend []uint32 `yaml:"set_as_path_prepend,omitempty"`

	// Three more things a rule may be about, for BGP routes only. A rule
	// with several of them is about the routes that fit all of them.
	// Community: routes that carry it, written 65001:100 or by name
	// (no-export, no-advertise, local-AS).
	Community string `yaml:"match_community,omitempty"`
	// OriginAS: routes that began in this AS. ThroughAS: routes whose path
	// holds this AS anywhere.
	OriginAS  uint32 `yaml:"match_origin_as,omitempty"`
	ThroughAS uint32 `yaml:"match_through_as,omitempty"`
	// Communities are put on the routes the rule accepts, beside the ones
	// they carry, or in their place with ReplaceCommunities.
	Communities        []string `yaml:"set_communities,omitempty"`
	ReplaceCommunities bool     `yaml:"replace_communities,omitempty"`
	// Options: everything further a rule may match and set (D227).
	Options bgpopt.RouteMapSet `yaml:"options,omitempty"`
}

// ListEntry is one line of an AS path list or a community list.
type ListEntry struct {
	Action string `yaml:"action,omitempty"` // permit (the default) | deny
	Value  string `yaml:"value"`
}

// IsDeny reports whether the entry takes what it fits out of the list.
func (e ListEntry) IsDeny() bool { return e.Action == Deny }

// ASPathList is a named list of regular expressions over the AS path of a
// BGP route (D227); the first entry that fits decides.
type ASPathList struct {
	Name    string      `yaml:"name"`
	Comment string      `yaml:"comment,omitempty"`
	Entries []ListEntry `yaml:"entries"`
}

// MaxLoginNotice bounds the notice of the login page.
const MaxLoginNotice = 2000

// Kinds of community list.
const (
	CommunityStandard = "standard"
	CommunityLarge    = "large"
	CommunityExtended = "extended"
)

// CommunityList is a named list of BGP communities (D227). Kind says of
// which sort. An entry holds the communities a route must all carry; with
// Regex it is a regular expression over the route's communities instead.
type CommunityList struct {
	Name    string      `yaml:"name"`
	Comment string      `yaml:"comment,omitempty"`
	Kind    string      `yaml:"kind,omitempty"` // standard (the default) | large | extended
	Regex   bool        `yaml:"regex,omitempty"`
	Entries []ListEntry `yaml:"entries"`
}

// KindOf returns the kind, the default written out.
func (l CommunityList) KindOf() string {
	if l.Kind == "" {
		return CommunityStandard
	}
	return l.Kind
}

// ASPathList and CommunityList return the named list, or nil.
func (c *Config) ASPathList(name string) *ASPathList {
	for i := range c.ASPathLists {
		if c.ASPathLists[i].Name == name {
			return &c.ASPathLists[i]
		}
	}
	return nil
}
func (c *Config) CommunityList(name string) *CommunityList {
	for i := range c.CommunityLists {
		if c.CommunityLists[i].Name == name {
			return &c.CommunityLists[i]
		}
	}
	return nil
}

// BGPOnly reports whether the rule is about something only BGP knows of a
// route: a community or the AS path.
func (r RouteMapRule) BGPOnly() bool {
	return r.Community != "" || r.OriginAS != 0 || r.ThroughAS != 0 || bgpopt.BGPOnly(bgpopt.Set(r.Options))
}

// BGPOnly reports whether a rule of the route map is.
func (m RouteMap) BGPOnly() bool {
	for _, r := range m.Rules {
		if r.BGPOnly() {
			return true
		}
	}
	return false
}

// ValidCommunity reports whether s is a community: two numbers of up to
// 65535 with a colon between them, or one of the names every router knows.
func ValidCommunity(s string) bool {
	switch s {
	case "no-export", "no-advertise", "local-AS":
		return true
	}
	a, b, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	for _, part := range []string{a, b} {
		if n, err := strconv.ParseUint(part, 10, 16); err != nil || strconv.FormatUint(n, 10) != part {
			return false
		}
	}
	return true
}

// IsDeny reports whether the rule refuses what it matches.
func (r RouteMapRule) IsDeny() bool { return r.Action == Deny }

// PrefixList returns the named prefix list, or nil.
func (c *Config) PrefixList(name string) *PrefixList {
	for i := range c.PrefixLists {
		if c.PrefixLists[i].Name == name {
			return &c.PrefixLists[i]
		}
	}
	return nil
}

// RouteMap returns the named route map, or nil.
func (c *Config) RouteMap(name string) *RouteMap {
	for i := range c.RouteMaps {
		if c.RouteMaps[i].Name == name {
			return &c.RouteMaps[i]
		}
	}
	return nil
}

// OSPF is the OSPF instance of a Virtual Router (SPEC §6): OSPFv2 for
// IPv4 and OSPFv3 for IPv6, chosen per interface.
type OSPF struct {
	// Enabled false keeps OSPF configured and not running (D225);
	// absent means enabled.
	Enabled *bool `yaml:"enabled,omitempty"`
	// Options are the further settings of the table in package bgpopt.
	Options  bgpopt.OSPFSet `yaml:"options,omitempty"`
	RouterID string         `yaml:"router_id,omitempty"`
	// Redistribute announces routes of other origins: connected, static,
	// bgp, kernel.
	Redistribute []string `yaml:"redistribute,omitempty"`
	// RedistributeMaps names a route map per origin in Redistribute: only
	// the routes it accepts are announced.
	RedistributeMaps map[string]string `yaml:"redistribute_route_maps,omitempty"`
	Interfaces       []OSPFInterface   `yaml:"interfaces,omitempty"`
	// Areas holds what is special about an area. An area that is only
	// named by an interface is an ordinary one and needs no entry.
	Areas []OSPFArea `yaml:"areas,omitempty"`
}

// Kinds of OSPF area.
const (
	AreaNormal = ""     // every route is known in it
	AreaStub   = "stub" // no routes from outside OSPF; a default route instead
	AreaNSSA   = "nssa" // as a stub, but routers in it may bring outside routes in
)

// OSPFArea is the settings of one area of a Virtual Router, for OSPFv2 and
// OSPFv3 alike. They matter on a router that joins the area to another.
type OSPFArea struct {
	Options bgpopt.OSPFAreaSet `yaml:"options,omitempty"`
	Area    string             `yaml:"area"`
	Type    string             `yaml:"type,omitempty"` // "" | stub | nssa
	// NoSummary keeps the routes of the other areas out as well, leaving
	// only the default route ("totally stubby").
	NoSummary bool `yaml:"no_summary,omitempty"`
	// Ranges are announced to the other areas in place of the area's own
	// smaller networks inside them.
	Ranges []string `yaml:"ranges,omitempty"`
}

// ID returns the area in dotted form.
func (a OSPFArea) ID() (string, bool) { return AreaID(a.Area) }

// IsEnabled reports whether OSPF runs: there is one and it is not
// switched off.
func (o *OSPF) IsEnabled() bool { return o != nil && (o.Enabled == nil || *o.Enabled) }

// OSPF authentication algorithms.
const (
	OSPFSHA256 = "hmac-sha-256" // the default
	OSPFMD5    = "md5"          // for neighbors that know nothing else; not in FIPS mode (D96)
)

// OSPFInterface is one interface of the Virtual Router that speaks OSPF.
type OSPFInterface struct {
	Options   bgpopt.OSPFIfSet `yaml:"options,omitempty"`
	Interface string           `yaml:"interface"` // label: Inside, Tunnel or loopback
	Area      string           `yaml:"area"`      // a number or dotted, such as 0 or 0.0.0.0
	// Families: ipv4 (OSPFv2), ipv6 (OSPFv3). Blank: ipv4.
	Families []string `yaml:"address_families,omitempty"`
	Cost     int      `yaml:"cost,omitempty"`
	// Passive: true announces the interface's networks without speaking
	// OSPF on it; false speaks OSPF on it, whatever the instance's
	// "Passive by Default" says; not set: as the instance says (D389).
	Passive *bool `yaml:"passive,omitempty"`
	// Network is point-to-point or broadcast. Blank: point-to-point on a
	// Tunnel Interface, broadcast elsewhere.
	Network string `yaml:"network,omitempty"`
	Hello   int    `yaml:"hello,omitempty"` // seconds; with Dead
	Dead    int    `yaml:"dead,omitempty"`
	BFD     bool   `yaml:"bfd,omitempty"`
	// Key authenticates the neighbors on this interface. KeyID and
	// Algorithm must be the same on all of them.
	Key       string `yaml:"key,omitempty"`
	KeyID     int    `yaml:"key_id,omitempty"`    // 1 when not set
	Algorithm string `yaml:"algorithm,omitempty"` // hmac-sha-256 when not set
}

// IsPassive reports whether OSPF only announces the networks of the
// interface and speaks to no neighbor on it: the interface's own setting,
// or without one the instance's "Passive by Default" (D389).
func (o *OSPF) IsPassive(oi OSPFInterface) bool {
	if oi.Passive != nil {
		return *oi.Passive
	}
	return o != nil && bgpopt.Set(o.Options).Bool("passive_default")
}

// Has reports whether the interface speaks OSPF for the family.
func (o OSPFInterface) Has(family string) bool {
	if len(o.Families) == 0 {
		return family == FamilyIPv4
	}
	for _, f := range o.Families {
		if f == family {
			return true
		}
	}
	return false
}

// AreaID returns the area in dotted form.
func (o OSPFInterface) AreaID() (string, bool) { return AreaID(o.Area) }

// AreaID writes an area, given as a number or dotted, in dotted form.
func AreaID(area string) (string, bool) {
	if n, err := strconv.ParseUint(area, 10, 32); err == nil {
		return fmt.Sprintf("%d.%d.%d.%d", byte(n>>24), byte(n>>16), byte(n>>8), byte(n)), true
	}
	parts := strings.Split(area, ".")
	if len(parts) != 4 {
		return "", false
	}
	for _, p := range parts {
		if n, err := strconv.Atoi(p); err != nil || n < 0 || n > 255 || (len(p) > 1 && p[0] == '0') {
			return "", false
		}
	}
	return area, true
}

// BGP is the BGP instance of a Virtual Router (SPEC §6).
type BGP struct {
	// Enabled false keeps the whole instance configured and not running
	// (D210); absent means enabled.
	Enabled  *bool  `yaml:"enabled,omitempty"`
	ASN      uint32 `yaml:"asn"`
	RouterID string `yaml:"router_id,omitempty"` // an IPv4 address; blank: chosen by the routing daemon
	// Networks are announced to the neighbors when they are in the
	// routing table; Aggregates are announced in place of, or beside,
	// the networks inside them.
	Networks   []BGPNetwork   `yaml:"networks,omitempty"`
	Aggregates []BGPAggregate `yaml:"aggregates,omitempty"`
	// Redistribute announces routes of other origins: connected, static,
	// ospf, kernel, local.
	Redistribute []string `yaml:"redistribute,omitempty"`
	// RedistributeMaps names a route map per origin in Redistribute: only
	// the routes it accepts are announced. RedistributeMetrics gives
	// them a metric.
	RedistributeMaps    map[string]string `yaml:"redistribute_route_maps,omitempty"`
	RedistributeMetrics map[string]uint32 `yaml:"redistribute_metrics,omitempty"`
	// Timers, graceful restart and the choice of the best path (D208).
	bgpopt.Instance `yaml:",inline"`
	// Options are all further settings of the instance, and IPv4 and IPv6
	// those of one family (D211).
	Options bgpopt.InstanceSet   `yaml:"options,omitempty"`
	IPv4    bgpopt.InstanceAFSet `yaml:"ipv4,omitempty"`
	IPv6    bgpopt.InstanceAFSet `yaml:"ipv6,omitempty"`
	// Every neighbor is configured: there are no dynamic neighbors (D213).
	Neighbors []BGPNeighbor `yaml:"neighbors,omitempty"`
}

// BGPNetwork is one announced network.
type BGPNetwork struct {
	Prefix   string
	Disabled bool
	Options  bgpopt.Set // of bgpopt.ScopeNetwork
}

func (n *BGPNetwork) UnmarshalYAML(node *yaml.Node) error {
	prefix, on, set, err := bgpopt.Entry(bgpopt.ScopeNetwork, "prefix", node)
	n.Prefix, n.Disabled, n.Options = prefix, !on, set
	return err
}

func (n BGPNetwork) MarshalYAML() (any, error) {
	return bgpopt.EntryYAML("prefix", n.Prefix, !n.Disabled, n.Options), nil
}

// BGPAggregate is one aggregate.
type BGPAggregate struct {
	Prefix   string
	Disabled bool
	Options  bgpopt.Set // of bgpopt.ScopeAggregate
}

func (n *BGPAggregate) UnmarshalYAML(node *yaml.Node) error {
	prefix, on, set, err := bgpopt.Entry(bgpopt.ScopeAggregate, "prefix", node)
	n.Prefix, n.Disabled, n.Options = prefix, !on, set
	return err
}

func (n BGPAggregate) MarshalYAML() (any, error) {
	return bgpopt.EntryYAML("prefix", n.Prefix, !n.Disabled, n.Options), nil
}

// BGPPeer is what a neighbor and a peer group both have. In a neighbor
// that belongs to a peer group, what is not set is as the group has it.
type BGPPeer struct {
	RemoteAS    uint32 `yaml:"remote_as,omitempty"`
	Description string `yaml:"description,omitempty"`
	Enabled     *bool  `yaml:"enabled,omitempty"`
	// BFD detects a dead path in about a second instead of BGP's own
	// minutes.
	BFD bool `yaml:"bfd,omitempty"`
	// Password is the TCP MD5 password; not available in FIPS mode (D96).
	Password string `yaml:"password,omitempty"`
	// Multihop is the number of hops to a neighbor that is not directly
	// connected; 0 for one that is.
	Multihop int `yaml:"multihop,omitempty"`
	// UpdateSource is the interface whose address the session uses,
	// usually a loopback, for a neighbor that is not directly connected.
	UpdateSource string `yaml:"update_source,omitempty"`
	Keepalive    int    `yaml:"keepalive,omitempty"` // seconds; with Hold
	Hold         int    `yaml:"hold,omitempty"`
	// Further timers and settings of the session (D208).
	bgpopt.Neighbor `yaml:",inline"`
	// Options are all further settings of the session; IPv4 and IPv6 are
	// what is done in one family, "activate" among them (D211).
	Options bgpopt.PeerSet   `yaml:"options,omitempty"`
	IPv4    bgpopt.PeerAFSet `yaml:"ipv4,omitempty"`
	IPv6    bgpopt.PeerAFSet `yaml:"ipv6,omitempty"`

	// As written before D211, when these applied to every family of the
	// neighbor. They are moved into IPv4 and IPv6 when read.
	OldFamilies         []string `yaml:"address_families,omitempty"`
	OldMaxPrefix        int      `yaml:"max_prefix,omitempty"`
	OldRouteMapIn       string   `yaml:"route_map_in,omitempty"`
	OldRouteMapOut      string   `yaml:"route_map_out,omitempty"`
	OldAllowASIn        int      `yaml:"allow_as_in,omitempty"`
	OldNextHopSelf      bool     `yaml:"next_hop_self,omitempty"`
	OldRemovePrivateAS  bool     `yaml:"remove_private_as,omitempty"`
	OldDefaultOriginate bool     `yaml:"default_originate,omitempty"`
	OldASOverride       bool     `yaml:"as_override,omitempty"`
	OldWeight           int      `yaml:"weight,omitempty"`
}

// BGPPeerProfile is a named set of settings for BGP neighbors, of the
// whole gateway (D214): a neighbor that names it has what it does not set
// itself as the profile has it. The routing daemon gets it as a peer
// group in every Virtual Router that uses it.
type BGPPeerProfile struct {
	Name    string `yaml:"name"`
	Comment string `yaml:"comment,omitempty"`
	BGPPeer `yaml:",inline"`
}

// BFDProfile is a named set of BFD timers (D214).
type BFDProfile struct {
	Name    string        `yaml:"name"`
	Comment string        `yaml:"comment,omitempty"`
	Options bgpopt.BFDSet `yaml:"options,omitempty"`
	// Builtin marks a profile that comes with the product (D218); it is
	// never in the configuration file.
	Builtin bool `yaml:"-"`
}

// PeerProfile finds a BGP peer profile.
func (c *Config) PeerProfile(name string) *BGPPeerProfile {
	if name == "" {
		return nil
	}
	for i := range c.BGPPeerProfiles {
		if c.BGPPeerProfiles[i].Name == name {
			return &c.BGPPeerProfiles[i]
		}
	}
	return nil
}

// BFDProfile finds a BFD profile.
func (c *Config) BFDProfile(name string) *BFDProfile {
	for i := range c.BFDProfiles {
		if c.BFDProfiles[i].Name == name {
			return &c.BFDProfiles[i]
		}
	}
	for _, p := range BuiltinBFDProfiles() {
		if p.Name == name {
			return &p
		}
	}
	return nil
}

// BGPNeighbor is one BGP session with the router at Address. Every
// neighbor is named by its address: there are neither dynamic neighbors
// nor neighbors by interface (D213, D217).
type BGPNeighbor struct {
	Address string `yaml:"address"`
	// Profile names a BGP peer profile.
	Profile string `yaml:"peer_profile,omitempty"`
	BGPPeer `yaml:",inline"`
}

// ID is what names the neighbor: its address.
func (n *BGPNeighbor) ID() string { return n.Address }

// IsEnabled reports whether the session is enabled (the default).
func (n *BGPPeer) IsEnabled() bool { return n.Enabled == nil || *n.Enabled }

// Family returns the settings of one family.
func (n *BGPPeer) Family(family string) bgpopt.Set {
	if family == FamilyIPv6 {
		return bgpopt.Set(n.IPv6)
	}
	return bgpopt.Set(n.IPv4)
}

// Opt returns the further settings of the session.
func (n *BGPPeer) Opt() bgpopt.Set { return bgpopt.Set(n.Options) }

// BGPActive reports whether the neighbor exchanges routes of a family: by
// itself, or through its peer profile.
func (c *Config) BGPActive(n *BGPNeighbor, family string) bool {
	if n.Family(family).Bool("activate") {
		return true
	}
	if g := c.PeerProfile(n.Profile); g != nil {
		return g.Family(family).Bool("activate")
	}
	return false
}

// Family returns the settings of the instance for one family.
func (b *BGP) Family(family string) bgpopt.Set {
	if family == FamilyIPv6 {
		return bgpopt.Set(b.IPv6)
	}
	return bgpopt.Set(b.IPv4)
}

// settle moves what was written before D211 to where it is now: the
// settings of a neighbor that applied to all its families go into each
// family, and a neighbor with no family named gets the one of its address.
func (p *BGPPeer) settle(address string, standalone bool) {
	fams := p.OldFamilies
	old := p.OldMaxPrefix != 0 || p.OldRouteMapIn != "" || p.OldRouteMapOut != "" || p.OldAllowASIn != 0 || p.OldNextHopSelf ||
		p.OldRemovePrivateAS || p.OldDefaultOriginate || p.OldASOverride || p.OldWeight != 0 || len(fams) > 0
	active := bgpopt.Set(p.IPv4).Bool("activate") || bgpopt.Set(p.IPv6).Bool("activate")
	if len(fams) == 0 && !active && (standalone || old) {
		if a, err := ParseAddr(address); err == nil {
			fams = []string{FamilyIPv6}
			if a.Is4() {
				fams = []string{FamilyIPv4}
			}
		}
	}
	for _, f := range fams {
		if f != FamilyIPv4 && f != FamilyIPv6 {
			continue
		}
		set := bgpopt.Set(p.IPv4)
		if f == FamilyIPv6 {
			set = bgpopt.Set(p.IPv6)
		}
		if set == nil {
			set = bgpopt.Set{}
		}
		set["activate"] = true
		put := func(key string, v any, is bool) {
			if _, has := set[key]; is && !has {
				set[key] = v
			}
		}
		put("max_prefix", int64(p.OldMaxPrefix), p.OldMaxPrefix > 0)
		put("route_map_in", p.OldRouteMapIn, p.OldRouteMapIn != "")
		put("route_map_out", p.OldRouteMapOut, p.OldRouteMapOut != "")
		put("allow_as_in", int64(p.OldAllowASIn), p.OldAllowASIn > 0)
		put("next_hop_self", "on", p.OldNextHopSelf)
		put("remove_private_as", "on", p.OldRemovePrivateAS)
		put("default_originate", true, p.OldDefaultOriginate)
		put("as_override", true, p.OldASOverride)
		put("weight", int64(p.OldWeight), p.OldWeight > 0)
		if f == FamilyIPv6 {
			p.IPv6 = bgpopt.PeerAFSet(set)
		} else {
			p.IPv4 = bgpopt.PeerAFSet(set)
		}
	}
	// A family that is neither stays, for the check to name it.
	var unknown []string
	for _, f := range fams {
		if f != FamilyIPv4 && f != FamilyIPv6 {
			unknown = append(unknown, f)
		}
	}
	p.OldFamilies, p.OldMaxPrefix, p.OldRouteMapIn, p.OldRouteMapOut, p.OldAllowASIn = unknown, 0, "", "", 0
	p.OldNextHopSelf, p.OldRemovePrivateAS, p.OldDefaultOriginate, p.OldASOverride, p.OldWeight = false, false, false, false, 0
}

// settleBGP brings every BGP instance to the form of D211.
func (c *Config) settleBGP() {
	// A route map rule said "add" of its large communities with a yes of
	// its own; it is one setting of two values now (D390).
	for i := range c.RouteMaps {
		for j := range c.RouteMaps[i].Rules {
			o := bgpopt.Set(c.RouteMaps[i].Rules[j].Options)
			if !o.Has("set_large_communities_additive") {
				continue
			}
			if o.Bool("set_large_communities_additive") && !o.Has("set_large_communities_mode") {
				o["set_large_communities_mode"] = "add"
			}
			delete(o, "set_large_communities_additive")
		}
	}
	for j := range c.BGPPeerProfiles {
		c.BGPPeerProfiles[j].settle("", false)
	}
	for i := range c.VirtualRouters {
		b := c.VirtualRouters[i].BGP
		if b == nil {
			continue
		}
		for j := range b.Neighbors {
			n := &b.Neighbors[j]
			n.settle(n.Address, n.Profile == "")
		}
	}
}

// NetworkPrefixes returns the announced networks as they are written.
func (b *BGP) NetworkPrefixes() []string {
	out := make([]string, 0, len(b.Networks))
	for _, n := range b.Networks {
		out = append(out, n.Prefix)
	}
	return out
}

// IsEnabled reports whether the instance runs: there is one and it is not
// switched off.
func (b *BGP) IsEnabled() bool { return b != nil && (b.Enabled == nil || *b.Enabled) }

// Kinds of NAT rule (SPEC §7, D45).
const (
	// NATStatic maps a network onto another of the same size, address for
	// address, per packet and without connection state.
	NATStatic = "static"
	// NATPort hides a network behind one address. It needs connection
	// state, for the traffic it matches only.
	NATPort = "port"
)

// Sides of a static NAT rule: whose addresses are being translated.
const (
	NATLocal = "local" // this site's addresses, as the peer sees them
	NATPeer  = "peer"  // the peer's addresses, as this site sees them
)

// NATRule translates addresses of the traffic that crosses the Tunnel
// Interface of the VPN Connection it belongs to, in both directions.
type NATRule struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"` // static | port
	// Interface is not written in a rule of a VPN Connection: the rule is
	// on that VPN's Tunnel Interface. It is read from configurations of
	// before D164, which kept the rules in the Virtual Router and named
	// the interface in each; and it is filled in by NATOf.
	Interface string `yaml:"interface,omitempty"`
	Side      string `yaml:"side,omitempty"` // local (default) | peer; static only
	// Real is the network as it really is; SeenAs is what it appears as
	// across the interface: a network of the same size for a static rule,
	// one address for a port rule.
	Real    string `yaml:"real"`
	SeenAs  string `yaml:"seen_as"`
	Comment string `yaml:"comment,omitempty"`
}

// PlacedNAT is a NAT rule with where it is: its VPN Connection, and, in
// Interface, that VPN's Tunnel Interface.
type PlacedNAT struct {
	NATRule
	VPN string
}

// NATOf returns the NAT rules that apply in a Virtual Router: those of
// every VPN Connection whose Tunnel Interface is in it, each with the
// Tunnel Interface filled in.
func (c *Config) NATOf(vr string) []PlacedNAT {
	var out []PlacedNAT
	for i := range c.VPNConnections {
		v := &c.VPNConnections[i]
		t := c.Tunnel(v.TunnelInterface)
		if t == nil || t.VirtualRouter != vr {
			continue
		}
		for _, n := range v.NAT {
			n.Interface = v.TunnelInterface
			out = append(out, PlacedNAT{NATRule: n, VPN: v.Name})
		}
	}
	return out
}

// moveNAT brings a configuration of before D164 up to date: a NAT rule
// kept in a Virtual Router goes to the VPN Connection whose Tunnel
// Interface it names. A rule that names something else (an Inside
// interface, a Tunnel Interface without a VPN Connection) has nowhere to
// go and stays, for the commit to point at.
func (c *Config) moveNAT() {
	for i := range c.VirtualRouters {
		vr := &c.VirtualRouters[i]
		var left []NATRule
		for _, n := range vr.NAT {
			moved := false
			for j := range c.VPNConnections {
				v := &c.VPNConnections[j]
				if t := c.Tunnel(v.TunnelInterface); !moved && v.TunnelInterface == n.Interface && t != nil && t.VirtualRouter == vr.Name {
					n.Interface = ""
					v.NAT, moved = append(v.NAT, n), true
				}
			}
			if !moved {
				left = append(left, n)
			}
		}
		vr.NAT = left
	}
}

// NATSide is the rule's side, local when not set.
func (n NATRule) NATSide() string {
	if n.Side == "" {
		return NATLocal
	}
	return n.Side
}

// Next-hop kinds of a static route.
const (
	NextHopIP        = "ip"
	NextHopInterface = "interface"
	NextHopDiscard   = "discard"
)

// StaticRoute is a route in a Virtual Router.
type StaticRoute struct {
	Destination string `yaml:"destination"`
	NextHop     string `yaml:"next_hop"`            // ip | interface | discard
	Gateway     string `yaml:"gateway,omitempty"`   // for ip
	Interface   string `yaml:"interface,omitempty"` // label, for ip and interface
	Metric      int    `yaml:"metric,omitempty"`
	Comment     string `yaml:"comment,omitempty"`
}

// TunnelInterface is the routed interface of a VPN (TUN-<id>). It belongs
// to a VPN Virtual Router and to nothing else (D93). While no enabled VPN
// Connection names it, it is unused and produces nothing (D101).
type TunnelInterface struct {
	ID            uint32   `yaml:"id"`
	VirtualRouter string   `yaml:"virtual_router,omitempty"`
	Addresses     []string `yaml:"addresses,omitempty"`
	MTU           int      `yaml:"mtu,omitempty"`
	Comment       string   `yaml:"comment,omitempty"`
	Tags          []string `yaml:"tags,omitempty"`
}

// Label is TUN-<id>, with at least two digits (D41).
func (t TunnelInterface) Label() string { return label.Format("TUN", int(t.ID)) }

// Loopback is an interface that exists only inside the gateway (LO-<id>),
// in a VPN Virtual Router: an address that is up whatever the links do.
type Loopback struct {
	ID            uint32   `yaml:"id"`
	VirtualRouter string   `yaml:"virtual_router,omitempty"`
	Addresses     []string `yaml:"addresses,omitempty"`
	Comment       string   `yaml:"comment,omitempty"`
	Tags          []string `yaml:"tags,omitempty"`
}

// Label is LO-<id>, with at least two digits.
func (l Loopback) Label() string { return label.Format("LO", int(l.ID)) }

// Ref is what an interface label says.
type Ref struct {
	Outside bool
	Number  int // the number of OUT-nn or IN-nn
}

// Parent is the label as it is written. (Until D201 a label could name a
// VLAN on another label's interface, and this was that other label.)
func (r Ref) Parent() string {
	if r.Outside {
		return label.Format("OUT", r.Number)
	}
	return label.Format("IN", r.Number)
}

// MaxOutside and MaxInside are the highest label numbers (D201). An Outside
// label has a routing table of its own, numbered from its label, and 999
// would be the table of the unused interfaces.
const (
	MaxOutside = label.MaxOutside
	MaxInside  = label.Max
)

// ParseInterface reads an interface label: OUT-0001 to OUT-0998 or IN-0001
// to IN-9999, the number always written with four digits (D202). A label says
// nothing of a VLAN: a VLAN is an interface with a label of its own
// (D189, D201).
func ParseInterface(label string) (Ref, bool) {
	if n, ok := OutsideNumber(label); ok {
		return Ref{Outside: true, Number: n}, true
	}
	if n, ok := InsideNumber(label); ok {
		return Ref{Number: n}, true
	}
	return Ref{}, false
}

// Proxy ID address families (D105).
const (
	FamilyIPv4 = "ipv4"
	FamilyIPv6 = "ipv6"
	FamilyBoth = "both"
)

// VPNConnection is one site-to-site VPN: what swanctl-tui split into an
// IKE Gateway and an IPSec Tunnel (D91).
type VPNConnection struct {
	Name    string `yaml:"name"`
	Enabled *bool  `yaml:"enabled,omitempty"`

	// Local end. The Outside Interface ties the VPN to its public
	// interface; exactly one of its addresses is the Local Address (D104).
	OutsideInterface string   `yaml:"outside_interface,omitempty"`
	LocalAddress     string   `yaml:"local_address,omitempty"`
	LocalID          model.ID `yaml:"local_id,omitempty"` // blank: the Local Address (D108)

	// PeerAddresses: the first is where the gateway starts the
	// negotiation; the peer may start it from any of them (D300).
	PeerAddresses PeerAddrs `yaml:"peer_address"`
	PeerID        model.ID  `yaml:"peer_id,omitempty"`

	Auth model.Auth `yaml:"auth"`

	IKEProfile   string `yaml:"ike_profile"`
	IPsecProfile string `yaml:"ipsec_profile"`

	TunnelInterface string   `yaml:"tunnel_interface"` // label, TUN-nn
	ProxyIDFamily   string   `yaml:"proxy_id_family,omitempty"`
	ProxyIDLocal    []string `yaml:"proxy_id_local,omitempty"`
	ProxyIDRemote   []string `yaml:"proxy_id_remote,omitempty"`
	Negotiation     string   `yaml:"negotiation,omitempty"` // initiate (default) | on_demand | wait
	Comment         string   `yaml:"comment,omitempty"`
	Tags            []string `yaml:"tags,omitempty"`
	// NAT rules translate addresses of the traffic through this VPN's
	// Tunnel Interface, in both directions (D164).
	NAT []NATRule `yaml:"nat,omitempty"`

	// Monitored: an alert goes out when it goes down and comes up (D375).
	Monitored bool `yaml:"monitored,omitempty"`

	// unplaced is true in one gateway's view of a shared configuration when
	// that gateway has no part of its own for this VPN Connection yet (no
	// Outside Interface and Local Address). Such a VPN Connection is not
	// applied on that gateway, and says so at commit; it is no fault.
	unplaced bool
}

// MaxPeerAddresses is how many addresses one peer may have (D300): one
// for each of its connections to the internet.
const MaxPeerAddresses = 4

// PeerAddrs are the addresses of a VPN Connection's peer, in order (D300).
// One is written as a value, as before the list, so that a file with one
// address per peer reads the same in a release of before; several are
// written as a list.
type PeerAddrs []string

// UnmarshalYAML takes a value or a list of values.
func (p *PeerAddrs) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		var s string
		if err := n.Decode(&s); err != nil {
			return err
		}
		*p = nil
		if s != "" {
			*p = PeerAddrs{s}
		}
		return nil
	case yaml.SequenceNode:
		var l []string
		if err := n.Decode(&l); err != nil {
			return err
		}
		*p = l
		return nil
	}
	return fmt.Errorf("line %d: the peer address must be an address, a host name or a list of addresses and host names", n.Line)
}

// MarshalYAML writes one address as a value and several as a list.
func (p PeerAddrs) MarshalYAML() (any, error) {
	switch len(p) {
	case 0:
		return "", nil
	case 1:
		return p[0], nil
	}
	return []string(p), nil
}

// MarshalJSON writes one address as a string and several as an array, as
// the API carried the one address before the list (D300).
func (p PeerAddrs) MarshalJSON() ([]byte, error) {
	v, _ := p.MarshalYAML()
	return json.Marshal(v)
}

// UnmarshalJSON takes a string or an array of strings.
func (p *PeerAddrs) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*p = nil
		if s != "" {
			*p = PeerAddrs{s}
		}
		return nil
	}
	var l []string
	if err := json.Unmarshal(b, &l); err != nil {
		return errors.New("peer_address must be a string or an array of strings")
	}
	*p = l
	return nil
}

// First is the address the gateway starts the negotiation with.
func (p PeerAddrs) First() string {
	if len(p) == 0 {
		return ""
	}
	return p[0]
}

// IsEnabled reports whether the VPN Connection is enabled (the default)
// and has its place on this gateway.
func (v *VPNConnection) IsEnabled() bool { return (v.Enabled == nil || *v.Enabled) && !v.unplaced }

// Unplaced reports whether this gateway has no part of its own for the
// VPN Connection yet.
func (v *VPNConnection) Unplaced() bool { return v.unplaced }

// Family is the Proxy ID address family, IPv4 when not set.
func (v *VPNConnection) Family() string {
	if v.ProxyIDFamily == "" {
		return FamilyIPv4
	}
	return v.ProxyIDFamily
}

// Label kinds.
var (
	reVR = regexp.MustCompile(`^VR-([0-9]{2,7})$`)
	// policyName is a name the routing daemon takes for a prefix list or
	// a route map.
	// objectName is the name of an address object or a tag. It begins with
	// a letter or an underscore, so that it is never mistaken for an address.
	objectName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,62}$`)
	policyName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)
	// listRegex is a regular expression of an AS path list or a community
	// list: nothing that could end the line or begin another command.
	listRegex = regexp.MustCompile(`^[0-9A-Za-z ^$_.*+?()\[\]|:-]{1,120}$`)
	// loginImageName is how a picture of the login page is named.
	loginImageName = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reName         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	reHost         = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$`)
)

func labelNumber(re *regexp.Regexp, s string) (int, bool) {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n < 1 {
		return 0, false
	}
	// A number is written with two digits at least and no more leading
	// zeros than that: VR-007 and TUN-01 are one object each, not two.
	if len(m[1]) > 2 && m[1][0] == '0' {
		return 0, false
	}
	return n, true
}

// OutsideNumber returns the number of an Outside label.
func OutsideNumber(s string) (int, bool) { return label.Parse("OUT", s) }

// InsideNumber returns the number of an Inside label.
func InsideNumber(s string) (int, bool) { return label.Parse("IN", s) }

// TunnelNumber returns the ID of a Tunnel Interface's label.
func TunnelNumber(s string) (int, bool) { return label.Parse("TUN", s) }

// labelKeys are the settings whose value is, or may be, an interface
// label. canonLabels writes each such value that is a label of the form of
// before D202 the way it is written now, so that a configuration of before
// reads as one of now. Nothing else of the text is looked at: not a
// comment, not a pre-shared key.
var labelKeys = map[string]bool{"label": true, "outside_interface": true, "tunnel_interface": true, "interface": true, "update_source": true}

func canonLabels(data []byte) []byte {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return data // the parse that follows says what is wrong
	}
	changed := false
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if v.Kind == yaml.ScalarNode && labelKeys[k.Value] {
					if c := label.Canon(v.Value); c != v.Value {
						v.Value, changed = c, true
					}
				}
			}
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	walk(&doc)
	// Single sign-on (SAML, D282) was removed (D299): a file written
	// before still reads, without it.
	if len(doc.Content) == 1 && doc.Content[0].Kind == yaml.MappingNode {
		root := doc.Content[0]
		for i := 0; i+1 < len(root.Content); i += 2 {
			if a := root.Content[i+1]; root.Content[i].Value == "admin_authentication" && a.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(a.Content); j += 2 {
					if a.Content[j].Value == "saml" {
						a.Content = append(a.Content[:j:j], a.Content[j+2:]...)
						changed = true
						break
					}
				}
			}
		}
	}
	if !changed {
		return data
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return data
	}
	return out
}

// OldLabels reports whether a configuration text has labels of the form of
// before D202, which are read as the labels of now.
func OldLabels(data []byte) bool { return !bytes.Equal(canonLabels(data), data) }

// VRNumber returns n of VR-<n>.
func VRNumber(name string) (int, bool) { return labelNumber(reVR, name) }

// New returns an empty configuration with the Virtual Router every
// gateway has from the install on (INSTALL §3.6).
func New() *Config {
	return &Config{SchemaVersion: SchemaVersion, VirtualRouters: []VirtualRouter{{Name: "VR-01"}}}
}

// parseFlat reads a configuration without sections. Unknown fields are an
// error: a misspelt setting must not be silently ignored.
func parseFlat(data []byte) (*Config, error) {
	c := &Config{}
	data = canonLabels(data)
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, err
	}
	if c.SchemaVersion == 0 {
		c.SchemaVersion = SchemaVersion
	}
	if c.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("the configuration has schema version %d, but this program reads version %d", c.SchemaVersion, SchemaVersion)
	}
	c.moveNAT()
	c.settleBGP()
	migrateProfiles(&c.IKEProfiles, &c.IPsecProfiles, c.VPNConnections)
	return c, nil
}

// BuiltinReplayWindow is the anti-replay window the gateway gives a
// built-in IPSec Crypto Profile in place of the profile's own (D96).
const BuiltinReplayWindow = 4096

// migrateProfiles brings the crypto profiles a configuration of an earlier
// release names to the built-ins of now (D333): a VPN Connection that
// names a renamed built-in names it by its new name, and one that names a
// retired built-in (NSA Suite B) has it as a profile of the
// configuration's own, with the same name and the settings the gateway
// gave it, its anti-replay window included. A profile the configuration
// defines itself is left alone, unless a built-in has taken its name since:
// it is then renamed, and the VPN Connections that named it follow (D339).
// What the configuration gives the operating system is the same; the next
// commit writes it so.
func migrateProfiles(ike *[]model.IKEProfile, esp *[]model.IPsecProfile, vpns []VPNConnection) {
	ikeRefs, espRefs := make([]*string, 0, len(vpns)), make([]*string, 0, len(vpns))
	for i := range vpns {
		ikeRefs = append(ikeRefs, &vpns[i].IKEProfile)
		espRefs = append(espRefs, &vpns[i].IPsecProfile)
	}
	model.RenameOwnBuiltinNames(ike, esp, ikeRefs, espRefs)
	ikeOwn := func(name string) bool {
		for _, p := range *ike {
			if p.Name == name {
				return true
			}
		}
		return false
	}
	espOwn := func(name string) bool {
		for _, p := range *esp {
			if p.Name == name {
				return true
			}
		}
		return false
	}
	addIKE, addESP := model.MigrateProfileRefs(ikeOwn, espOwn, ikeRefs, espRefs)
	for i := range addESP {
		if a := &addESP[i].AntiReplay; a.Enabled && a.Window < BuiltinReplayWindow {
			a.Window = BuiltinReplayWindow
		}
	}
	*ike = append(*ike, addIKE...)
	*esp = append(*esp, addESP...)
}

// Parse reads a configuration in either format. One with a section per
// gateway must have at most one section here, since nothing says whose
// view is wanted; ParseFor reads any.
func Parse(data []byte) (*Config, error) {
	if !isShared(data) {
		return parseFlat(data)
	}
	s, err := ParseShared(data)
	if err != nil {
		return nil, err
	}
	switch len(s.Gateways) {
	case 0:
		return nil, fmt.Errorf("the configuration names no gateway. The program cannot read it if it does not know which gateway it is for")
	case 1:
		return s.View(s.Gateways[0].UUID, s.Gateways[0].Name), nil
	}
	return nil, fmt.Errorf("the configuration has %d gateways. The program cannot read it if it does not know which gateway view is necessary", len(s.Gateways))
}

// ParseFor reads a configuration as the gateway with the given UUID sees
// it. A file of before the sections becomes that gateway's own. With no
// UUID it is Parse.
func ParseFor(data []byte, uuid, name string) (*Config, error) {
	if uuid == "" {
		return Parse(data)
	}
	if !isShared(data) {
		c, err := parseFlat(data)
		if err != nil {
			return nil, err
		}
		return c.Owned(uuid, name), nil
	}
	s, err := ParseShared(data)
	if err != nil {
		return nil, err
	}
	return s.View(uuid, name), nil
}

// Owned makes a configuration without sections the given gateway's own:
// written out, it has a section for that gateway. One that has an origin
// already, or no UUID to give it, is returned as it is.
func (c *Config) Owned(uuid, name string) *Config {
	if c.origin == nil && uuid != "" {
		c.origin, c.gateway, c.gatewayName = &Shared{SchemaVersion: SharedVersion}, uuid, name
	}
	return c
}

// Gateway is the UUID of the gateway whose view this is; empty for a
// configuration without sections. GatewayName is its host name.
func (c *Config) Gateway() string     { return c.gateway }
func (c *Config) GatewayName() string { return c.gatewayName }

// IsShared reports whether a configuration text is in the format with a
// section per gateway.
func IsShared(data []byte) bool { return isShared(data) }

// EveryView returns the configuration as each gateway with a section in
// the file sees it, this gateway's first.
func (c *Config) EveryView() []*Config {
	out := []*Config{c}
	if c.origin == nil {
		return out
	}
	whole := c.origin.with(c.gateway, c.gatewayName, c)
	for _, g := range whole.Gateways {
		if g.UUID != c.gateway {
			out = append(out, whole.View(g.UUID, g.Name))
		}
	}
	return out
}

// CertificateUsers names the VPN Connections, of every gateway in the
// file, that use an object of the PKI: a certificate (own is this
// gateway's own, or a peer's to pin) or a trusted CA. Each is said once,
// with the gateway when it is another's.
func (c *Config) CertificateUsers(name string, trustedCA bool) []string {
	var out []string
	seen := map[string]bool{}
	for i, view := range c.EveryView() {
		for _, v := range view.VPNConnections {
			used := false
			if trustedCA {
				used = v.Auth.Peer.Method == "certificate" && v.Auth.Peer.CA == name
			} else {
				used = (v.Auth.Local.Method == "certificate" && v.Auth.Local.Cert == name) || (v.Auth.Peer.Method == "certificate" && v.Auth.Peer.Cert == name)
			}
			if !used {
				continue
			}
			who := v.Name
			if i > 0 && view.gatewayName != "" {
				who += " (on " + view.gatewayName + ")"
			}
			if !seen[who] && !seen[v.Name] {
				out = append(out, who)
			}
			seen[who] = true
			if i == 0 {
				seen[v.Name] = true
			}
		}
	}
	return out
}

// TrustedCAUsers names what uses a trusted CA beside VPN Connections: the
// directory that knows admins, and the servers the log is sent to. It
// counts while it is switched off too: switched on again, it would be
// without its CA (D362).
func (c *Config) TrustedCAUsers(name string) []string {
	var out []string
	if c.AdminAuth != nil && c.AdminAuth.LDAP != nil && c.AdminAuth.LDAP.TrustedCA == name {
		out = append(out, "LDAP authentication")
	}
	if c.Syslog != nil {
		for _, s := range c.Syslog.Servers {
			if s.TransportOf() == SyslogTLS && s.TrustedCA == name {
				out = append(out, "remote syslog (server "+s.Address+")")
			}
		}
	}
	return append(out, c.alertsCAUsers(name)...)
}

// OtherGateways names the gateways that have a section in the file besides
// the one whose view this is.
func (c *Config) OtherGateways() []Gateway {
	var out []Gateway
	if c.origin != nil {
		for _, g := range c.origin.Gateways {
			if g.UUID != c.gateway {
				out = append(out, Gateway{UUID: g.UUID, Name: g.Name})
			}
		}
	}
	return out
}

// HasSection reports whether the file holds a section for the gateway
// whose view this is. False, while other gateways have one, is what §8.8
// calls a configuration that belongs to other hardware.
func (c *Config) HasSection() bool {
	if c.origin == nil {
		return true
	}
	for _, g := range c.origin.Gateways {
		if g.UUID == c.gateway {
			return true
		}
	}
	return len(c.origin.Gateways) == 0
}

// Marshal writes the configuration as YAML: the whole file with this
// gateway's view put back into it, or, for a configuration of before the
// sections, as it is.
func (c *Config) Marshal() ([]byte, error) {
	if c.origin != nil {
		return c.origin.with(c.gateway, c.gatewayName, c).Marshal()
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return b.Bytes(), enc.Close()
}

// Interface returns the interface with the label, or nil.
func (c *Config) Interface(label string) *Interface {
	for i := range c.Interfaces {
		if c.Interfaces[i].Label == label {
			return &c.Interfaces[i]
		}
	}
	return nil
}

// Tunnel returns the Tunnel Interface with the label, or nil.
func (c *Config) Tunnel(label string) *TunnelInterface {
	for i := range c.TunnelInterfaces {
		if c.TunnelInterfaces[i].Label() == label {
			return &c.TunnelInterfaces[i]
		}
	}
	return nil
}

// VR returns the Virtual Router with the name, or nil.
func (c *Config) VR(name string) *VirtualRouter {
	for i := range c.VirtualRouters {
		if c.VirtualRouters[i].Name == name {
			return &c.VirtualRouters[i]
		}
	}
	return nil
}

// IKE returns the IKE Crypto Profile with the name, the configuration's own
// first, then the built-in ones.
func (c *Config) IKE(name string) *model.IKEProfile {
	for i := range c.IKEProfiles {
		if c.IKEProfiles[i].Name == name {
			return &c.IKEProfiles[i]
		}
	}
	for _, p := range model.BuiltinIKEProfiles() {
		if p.Name == name {
			return &p
		}
	}
	return nil
}

// IPsec returns the IPSec Crypto Profile with the name.
func (c *Config) IPsec(name string) *model.IPsecProfile {
	for i := range c.IPsecProfiles {
		if c.IPsecProfiles[i].Name == name {
			return &c.IPsecProfiles[i]
		}
	}
	for _, p := range model.BuiltinIPsecProfiles() {
		if p.Name == name {
			return &p
		}
	}
	return nil
}

// UsedBy returns the enabled VPN Connection that names the Tunnel
// Interface, or nil: the interface is then unused (D101).
func (c *Config) UsedBy(tunnelLabel string) *VPNConnection {
	for i := range c.VPNConnections {
		if v := &c.VPNConnections[i]; v.IsEnabled() && v.TunnelInterface == tunnelLabel {
			return v
		}
	}
	return nil
}

// IsHostName reports whether a peer address is a host name and not an IP
// address. A name has at least two labels and a last label that starts
// with a letter, so that a mistyped IP address is not taken for a name.
func IsHostName(s string) bool { return len(s) <= 253 && reHost.MatchString(s) }

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Redacted stands in for a pre-shared key wherever a configuration is
// shown: keys are write-only through the API (SPEC §9).
const Redacted = "********"

// Redact returns a copy in which every pre-shared key and BGP password
// is replaced by the placeholder.
func (c *Config) Redact() *Config {
	out := c.redactFlat()
	if c.origin == nil {
		return out
	}
	// The other gateways' sections hold secrets too.
	whole := c.origin.with(c.gateway, c.gatewayName, out)
	for _, g := range c.origin.Gateways {
		if g.UUID != c.gateway {
			whole = whole.with(g.UUID, g.Name, c.origin.with(c.gateway, c.gatewayName, c).View(g.UUID, g.Name).redactFlat())
		}
	}
	return whole.View(c.gateway, c.gatewayName)
}

func (c *Config) redactFlat() *Config {
	out := *c
	out.VPNConnections = append([]VPNConnection(nil), c.VPNConnections...)
	for i := range out.VPNConnections {
		if out.VPNConnections[i].Auth.PSK != "" {
			out.VPNConnections[i].Auth.PSK = Redacted
		}
		if out.VPNConnections[i].Auth.PeerPSK != "" {
			out.VPNConnections[i].Auth.PeerPSK = Redacted
		}
	}
	// The password of the account the directory is searched with (D279).
	if c.AdminAuth != nil {
		a := *c.AdminAuth
		if a.LDAP != nil {
			l := *a.LDAP
			if l.BindPassword != "" {
				l.BindPassword = Redacted
			}
			a.LDAP = &l
		}
		if a.RADIUS != nil {
			r := *a.RADIUS
			if r.Secret != "" {
				r.Secret = Redacted
			}
			a.RADIUS = &r
		}
		if a.TACACS != nil {
			t := *a.TACACS
			if t.Secret != "" {
				t.Secret = Redacted
			}
			a.TACACS = &t
		}
		out.AdminAuth = &a
	}
	// The mail account's password and the webhook secret (D375).
	out.Alerts = alertsRedacted(c.Alerts)
	// The passphrase of the scheduled backups (D320).
	if c.Backups != nil {
		b := *c.Backups
		if b.Passphrase != "" {
			b.Passphrase = Redacted
		}
		out.Backups = &b
	}
	// The passphrases of the SNMP users (D244).
	if c.SNMP != nil {
		snmp := *c.SNMP
		snmp.Users = append([]SNMPUser(nil), c.SNMP.Users...)
		for i := range snmp.Users {
			if snmp.Users[i].AuthPassword != "" {
				snmp.Users[i].AuthPassword = Redacted
			}
			if snmp.Users[i].PrivacyPassword != "" {
				snmp.Users[i].PrivacyPassword = Redacted
			}
		}
		out.SNMP = &snmp
	}
	out.BGPPeerProfiles = append([]BGPPeerProfile(nil), c.BGPPeerProfiles...)
	for i := range out.BGPPeerProfiles {
		if out.BGPPeerProfiles[i].Password != "" {
			out.BGPPeerProfiles[i].Password = Redacted
		}
	}
	out.VirtualRouters = append([]VirtualRouter(nil), c.VirtualRouters...)
	for i := range out.VirtualRouters {
		if o := out.VirtualRouters[i].OSPF; o != nil {
			no := *o
			no.Interfaces = append([]OSPFInterface(nil), o.Interfaces...)
			for j := range no.Interfaces {
				if no.Interfaces[j].Key != "" {
					no.Interfaces[j].Key = Redacted
				}
			}
			out.VirtualRouters[i].OSPF = &no
		}
		b := out.VirtualRouters[i].BGP
		if b == nil {
			continue
		}
		nb := *b
		nb.Neighbors = append([]BGPNeighbor(nil), b.Neighbors...)
		for j := range nb.Neighbors {
			if nb.Neighbors[j].Password != "" {
				nb.Neighbors[j].Password = Redacted
			}
		}
		out.VirtualRouters[i].BGP = &nb
	}
	return &out
}

// bgpPassword finds the real password of a neighbor in a configuration.
func (c *Config) bgpPassword(vr, address string) string {
	if c == nil {
		return ""
	}
	if v := c.VR(vr); v != nil && v.BGP != nil {
		for _, n := range v.BGP.Neighbors {
			if n.ID() == address && n.Password != Redacted {
				return n.Password
			}
		}
	}
	return ""
}

// ospfKey finds the real key of an OSPF interface in a configuration.
func (c *Config) ospfKey(vr, iface string) string {
	if c == nil {
		return ""
	}
	if v := c.VR(vr); v != nil && v.OSPF != nil {
		for _, o := range v.OSPF.Interfaces {
			if o.Interface == iface && o.Key != Redacted {
				return o.Key
			}
		}
	}
	return ""
}

// RestoreSecrets puts the real pre-shared keys and BGP passwords back
// where a configuration that came from an admin still holds the
// placeholder, taking each from the object of the same name in one of the
// given configurations. It returns the objects whose secret is not known,
// in words, so that the admin can be asked to enter it.
func (c *Config) RestoreSecrets(from ...*Config) (missing []string) {
	missing = c.restoreFlat(from...)
	if c.origin == nil {
		return missing
	}
	// The same for what the other gateways own, each from its own view of
	// the configurations given.
	for _, g := range c.origin.Gateways {
		if g.UUID == c.gateway {
			continue
		}
		view := c.origin.View(g.UUID, g.Name)
		var theirs []*Config
		for _, f := range from {
			if f != nil && f.origin != nil {
				theirs = append(theirs, f.origin.with(f.gateway, f.gatewayName, f).View(g.UUID, g.Name))
			}
		}
		for _, m := range view.restoreFlat(theirs...) {
			missing = append(missing, "Gateway "+g.label()+": "+m)
		}
		c.origin = c.origin.with(g.UUID, g.Name, view)
	}
	return missing
}

// SameDestination reports whether a password kept for l may be sent where
// o says (D293): the same account, to the same servers, met the same way.
// A password is never sent to a server it was not entered for.
func (l *LDAP) SameDestination(o *LDAP) bool {
	return l.BindDN == o.BindDN && sameServers(l.Servers, o.Servers) && l.SecurityOf() == o.SecurityOf() && l.TrustedCA == o.TrustedCA
}

// SameDestination reports whether the secret kept for r may be used with
// the servers o names (D293).
func (r *RADIUS) SameDestination(o *RADIUS) bool { return sameServers(r.Servers, o.Servers) }

// SameDestination reports whether the key kept for t may be used with the
// servers o names (D293, D299).
func (t *TACACS) SameDestination(o *TACACS) bool { return sameServers(t.Servers, o.Servers) }

// sameServers reports whether two lists name the same servers, in any order.
func sameServers(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, s := range a {
		seen[strings.ToLower(strings.TrimSpace(s))]++
	}
	for _, s := range b {
		k := strings.ToLower(strings.TrimSpace(s))
		if seen[k] == 0 {
			return false
		}
		seen[k]--
	}
	return true
}

func (c *Config) restoreFlat(from ...*Config) (missing []string) {
	if c.AdminAuth != nil && c.AdminAuth.LDAP != nil && c.AdminAuth.LDAP.BindPassword == Redacted {
		l := *c.AdminAuth.LDAP
		l.BindPassword = ""
		for _, f := range from {
			if f != nil && f.AdminAuth != nil && f.AdminAuth.LDAP != nil && l.BindPassword == "" {
				if v := f.AdminAuth.LDAP.BindPassword; v != Redacted && f.AdminAuth.LDAP.SameDestination(&l) {
					l.BindPassword = v
				}
			}
		}
		if l.BindPassword == "" {
			missing = append(missing, "LDAP authentication: type the password of the search account. The gateway does not have it")
		}
		a := *c.AdminAuth
		a.LDAP = &l
		c.AdminAuth = &a
	}
	if c.AdminAuth != nil && c.AdminAuth.RADIUS != nil && c.AdminAuth.RADIUS.Secret == Redacted {
		r := *c.AdminAuth.RADIUS
		r.Secret = ""
		for _, f := range from {
			if f != nil && f.AdminAuth != nil && f.AdminAuth.RADIUS != nil && r.Secret == "" {
				if v := f.AdminAuth.RADIUS.Secret; v != Redacted && f.AdminAuth.RADIUS.SameDestination(&r) {
					r.Secret = v
				}
			}
		}
		if r.Secret == "" {
			missing = append(missing, "RADIUS authentication: type the shared secret. The gateway does not have it")
		}
		a := *c.AdminAuth
		a.RADIUS = &r
		c.AdminAuth = &a
	}
	if c.AdminAuth != nil && c.AdminAuth.TACACS != nil && c.AdminAuth.TACACS.Secret == Redacted {
		t := *c.AdminAuth.TACACS
		t.Secret = ""
		for _, f := range from {
			if f != nil && f.AdminAuth != nil && f.AdminAuth.TACACS != nil && t.Secret == "" {
				if v := f.AdminAuth.TACACS.Secret; v != Redacted && f.AdminAuth.TACACS.SameDestination(&t) {
					t.Secret = v
				}
			}
		}
		if t.Secret == "" {
			missing = append(missing, "TACACS+ authentication: type the shared key. The gateway does not have it")
		}
		a := *c.AdminAuth
		a.TACACS = &t
		c.AdminAuth = &a
	}
	if c.SNMP != nil {
		for i := range c.SNMP.Users {
			u := &c.SNMP.Users[i]
			for _, pw := range []struct {
				at   *string
				what string
				of   func(SNMPUser) string
			}{{&u.AuthPassword, "authentication", func(o SNMPUser) string { return o.AuthPassword }}, {&u.PrivacyPassword, "privacy", func(o SNMPUser) string { return o.PrivacyPassword }}} {
				if *pw.at != Redacted {
					continue
				}
				*pw.at = ""
				for _, f := range from {
					if f == nil || f.SNMP == nil {
						continue
					}
					for _, old := range f.SNMP.Users {
						if v := pw.of(old); old.Name == u.Name && v != "" && v != Redacted && *pw.at == "" {
							*pw.at = v
						}
					}
				}
				if *pw.at == "" {
					missing = append(missing, "SNMP user "+u.Name+": type its "+pw.what+" passphrase. The gateway does not have it")
				}
			}
		}
	}
	missing = append(missing, c.restoreAlerts(from...)...)
	if c.Backups != nil && c.Backups.Passphrase == Redacted {
		b := *c.Backups
		b.Passphrase = ""
		for _, f := range from {
			if f != nil && f.Backups != nil && f.Backups.Passphrase != "" && f.Backups.Passphrase != Redacted {
				b.Passphrase = f.Backups.Passphrase
				break
			}
		}
		if b.Passphrase == "" {
			missing = append(missing, "Backups: type the passphrase. The gateway does not have it")
		}
		c.Backups = &b
	}
	for i := range c.BGPPeerProfiles {
		p := &c.BGPPeerProfiles[i]
		if p.Password != Redacted {
			continue
		}
		p.Password = ""
		for _, f := range from {
			if f == nil {
				continue
			}
			if old := f.PeerProfile(p.Name); old != nil && old.Password != "" && old.Password != Redacted {
				p.Password = old.Password
				break
			}
		}
		if p.Password == "" {
			missing = append(missing, "BGP peer profile "+p.Name+": type its password. The gateway does not have it")
		}
	}
	for i := range c.VPNConnections {
		v := &c.VPNConnections[i]
		// The key this gateway sends, and the one the peer sends (D301).
		for _, k := range []struct {
			field func(*VPNConnection) *string
			what  string
		}{
			{func(x *VPNConnection) *string { return &x.Auth.PSK }, "its pre-shared key"},
			{func(x *VPNConnection) *string { return &x.Auth.PeerPSK }, "the pre-shared key that the peer sends"},
		} {
			if *k.field(v) != Redacted {
				continue
			}
			found, other := false, false
			for n, f := range from {
				if f == nil || found {
					continue
				}
				for j := range f.VPNConnections {
					w := &f.VPNConnections[j]
					if o := *k.field(w); w.Name != v.Name || o == "" || o == Redacted {
						continue
					} else if !c.keyFits(v, from, n, w) {
						other = true
					} else {
						*k.field(v), found = o, true
						break
					}
				}
			}
			switch {
			case found:
			case other:
				missing = append(missing, "VPN Connection "+v.Name+": type "+k.what+" again. The key that the gateway kept is for a different peer address or a different identity")
			default:
				missing = append(missing, "VPN Connection "+v.Name+": type "+k.what+". The gateway does not have it")
			}
		}
	}
	for i := range c.VirtualRouters {
		v := &c.VirtualRouters[i]
		if v.OSPF == nil {
			continue
		}
		for j := range v.OSPF.Interfaces {
			o := &v.OSPF.Interfaces[j]
			if o.Key != Redacted {
				continue
			}
			o.Key = ""
			for _, f := range from {
				if k := f.ospfKey(v.Name, o.Interface); k != "" {
					o.Key = k
					break
				}
			}
			if o.Key == "" {
				missing = append(missing, "Virtual Router "+v.Name+", OSPF on "+o.Interface+": type its key. The gateway does not have it")
			}
		}
	}
	for i := range c.VirtualRouters {
		v := &c.VirtualRouters[i]
		if v.BGP == nil {
			continue
		}
		restore := func(p *BGPPeer, id, what string) {
			if p.Password != Redacted {
				return
			}
			p.Password = ""
			for _, f := range from {
				if pw := f.bgpPassword(v.Name, id); pw != "" {
					p.Password = pw
					break
				}
			}
			if p.Password == "" {
				missing = append(missing, "Virtual Router "+v.Name+", BGP "+what+": type its password. The gateway does not have it")
			}
		}
		for j := range v.BGP.Neighbors {
			n := &v.BGP.Neighbors[j]
			restore(&n.BGPPeer, n.ID(), "neighbor "+n.ID())
		}
	}
	return missing
}
