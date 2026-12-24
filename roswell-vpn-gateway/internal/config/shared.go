// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"roswell-vpn-gateway/internal/model"
)

// SharedVersion is the schema version of a configuration file with a
// section per gateway (D164).
const SharedVersion = 2

// Shared is the configuration file as it is written: what is common to
// every gateway that holds it, and a section per gateway for that
// gateway's own values (SPEC §8.2). A gateway by itself holds the same
// file with its one section (§8.8). The rest of the program works on one
// gateway's view of it, a Config.
//
// The common lists use the same types as a Config, with the fields that
// belong to a gateway left empty: an interface's addresses, a Virtual
// Router's routes and routing protocols, a Tunnel Interface's addresses,
// a VPN Connection's local end.
type Shared struct {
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
	BGPPeerProfiles  []BGPPeerProfile     `yaml:"bgp_peer_profiles,omitempty"`
	BFDProfiles      []BFDProfile         `yaml:"bfd_profiles,omitempty"`
	ClusterAddresses *ClusterAddresses    `yaml:"cluster_addresses,omitempty"`
	LLDP             *LLDP                `yaml:"lldp,omitempty"`
	SNMP             *SNMP                `yaml:"snmp,omitempty"`
	Syslog           *Syslog              `yaml:"syslog,omitempty"`
	Backups          *Backups             `yaml:"backups,omitempty"`
	Alerts           *Alerts              `yaml:"alerts,omitempty"`
	Updates          *UpdateSchedule      `yaml:"updates,omitempty"`
	AdminAuth        *AdminAuth           `yaml:"admin_authentication,omitempty"`
	LoginNotice      *string              `yaml:"login_notice,omitempty"`
	LoginImages      map[string]string    `yaml:"login_images,omitempty"`
	ASPathLists      []ASPathList         `yaml:"as_path_lists,omitempty"`
	CommunityLists   []CommunityList      `yaml:"community_lists,omitempty"`
	Management       Management           `yaml:"management,omitempty"`
	// Gateways holds each gateway's own values, in the order the gateways
	// came to the configuration.
	Gateways []Gateway `yaml:"gateways,omitempty"`
}

// Gateway is one gateway's section: what only it has. UUID says whose it
// is; Name is the gateway's host name, for people.
type Gateway struct {
	UUID string `yaml:"uuid"`
	Name string `yaml:"name,omitempty"`
	// Interfaces: the addresses, gateways and MTU of each label here.
	Interfaces []Interface `yaml:"interfaces,omitempty"`
	// TunnelInterfaces and Loopbacks: their addresses here.
	TunnelInterfaces []TunnelInterface `yaml:"tunnel_interfaces,omitempty"`
	Loopbacks        []Loopback        `yaml:"loopbacks,omitempty"`
	// VirtualRouters: static routes, BGP and OSPF here.
	VirtualRouters []VirtualRouter `yaml:"virtual_routers,omitempty"`
	// VPNConnections: the local end of each here.
	VPNConnections []GatewayVPN `yaml:"vpn_connections,omitempty"`
	// Management: this gateway's host name, management addresses and
	// routes, and name servers (D174).
	Management *System `yaml:"management,omitempty"`
	// WebCertificates: this gateway's web interface's certificates (D346).
	WebCertificates *WebCertificates `yaml:"web_certificates,omitempty"`
}

func (g Gateway) label() string {
	if g.Name != "" {
		return g.Name
	}
	return g.UUID
}

// GatewayVPN is one gateway's end of a VPN Connection: where it ends on
// this gateway and how this gateway names and proves itself. NAT holds
// the rules that hide a network behind one address, which is an address
// of this gateway; rules that map a network onto another of the same
// size are common.
type GatewayVPN struct {
	Name             string    `yaml:"name"`
	OutsideInterface string    `yaml:"outside_interface,omitempty"`
	LocalAddress     string    `yaml:"local_address,omitempty"`
	LocalID          model.ID  `yaml:"local_id,omitempty"`
	LocalCert        string    `yaml:"local_cert,omitempty"`
	NAT              []NATRule `yaml:"nat,omitempty"`
}

// Syntax says what is wrong with a text that is not YAML at all, with the
// line, or nil. It comes before anything is made of the text's format: a
// file that cannot be read has no format (D277).
//
// A text that comes from outside goes through here before it is decoded:
// anchors and aliases are refused (D363). The product writes none, and a
// long text with an anchor, named again ten thousand times in a few
// characters each, is written out in full when the configuration is stored.
func Syntax(data []byte) error {
	if len(data) > MaxText {
		return errTooLarge
	}
	var n yaml.Node
	err := yaml.Unmarshal(data, &n)
	if err == nil {
		return noAliases(&n)
	}
	msg := strings.TrimPrefix(err.Error(), "yaml: ")
	if strings.Contains(msg, "mapping values are not allowed") {
		msg += `: put a value that contains ": " (a comment, for example) in quotes`
	}
	return errors.New(msg)
}

// MaxText bounds a configuration as text: what is sent, and what is stored.
// The cluster channel takes no larger one.
const MaxText = 4 << 20

var errTooLarge = fmt.Errorf("the configuration is larger than %d MB as text", MaxText>>20)

// Fits reports why a configuration is too large to be stored, or nil.
func Fits(text []byte) error {
	if len(text) > MaxText {
		return errTooLarge
	}
	return nil
}

func noAliases(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode {
		return fmt.Errorf("line %d: *%s refers to a value in a different part of the text. Write the value itself. The configuration has no anchors (&) and aliases (*)", n.Line, n.Value)
	}
	if n.Anchor != "" {
		return fmt.Errorf("line %d: &%s names a value for use in a different part of the text. Write the value where it is used. The configuration has no anchors (&) and aliases (*)", n.Line, n.Anchor)
	}
	for _, c := range n.Content {
		if err := noAliases(c); err != nil {
			return err
		}
	}
	return nil
}

// isShared reports whether the text is a configuration with sections.
func isShared(data []byte) bool {
	var head struct {
		SchemaVersion int `yaml:"schema_version"`
	}
	_ = yaml.Unmarshal(data, &head)
	return head.SchemaVersion == SharedVersion
}

// ParseShared reads a configuration with a section per gateway. Unknown
// fields are an error.
func ParseShared(data []byte) (*Shared, error) {
	s := &Shared{}
	data = canonLabels(data)
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(s); err != nil {
		return nil, err
	}
	if s.SchemaVersion != SharedVersion {
		return nil, fmt.Errorf("the configuration has schema version %d, but this program reads version %d and, without sections, version %d", s.SchemaVersion, SharedVersion, SchemaVersion)
	}
	seen := map[string]bool{}
	for _, g := range s.Gateways {
		if g.UUID == "" {
			return nil, fmt.Errorf("the section of a gateway has no UUID")
		}
		if seen[g.UUID] {
			return nil, fmt.Errorf("gateway %s has two sections", g.UUID)
		}
		seen[g.UUID] = true
	}
	migrateProfiles(&s.IKEProfiles, &s.IPsecProfiles, s.VPNConnections)
	return s, nil
}

// Marshal writes the file as YAML.
func (s *Shared) Marshal() ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return b.Bytes(), enc.Close()
}

func (s *Shared) section(uuid string) *Gateway {
	for i := range s.Gateways {
		if s.Gateways[i].UUID == uuid {
			return &s.Gateways[i]
		}
	}
	return nil
}

// View returns the configuration as one gateway has it: the common part
// with that gateway's own values put in. A gateway without a section has
// the common part alone. name is that gateway's present host name.
func (s *Shared) View(uuid, name string) *Config {
	c := &Config{SchemaVersion: SchemaVersion, origin: s, gateway: uuid, gatewayName: name,
		IKEProfiles: s.IKEProfiles, IPsecProfiles: s.IPsecProfiles, Addresses: s.Addresses, Tags: s.Tags,
		PrefixLists: s.PrefixLists, RouteMaps: s.RouteMaps, BGPPeerProfiles: s.BGPPeerProfiles, BFDProfiles: s.BFDProfiles, ASPathLists: s.ASPathLists, CommunityLists: s.CommunityLists, ClusterAddresses: s.ClusterAddresses, LLDP: s.LLDP, SNMP: s.SNMP, Syslog: s.Syslog, Backups: s.Backups, Alerts: s.Alerts, Updates: s.Updates, AdminAuth: s.AdminAuth, LoginNotice: s.LoginNotice, LoginImages: s.LoginImages, Management: s.Management}
	g := s.section(uuid)
	if g == nil {
		g = &Gateway{}
	}
	if g.Management != nil {
		own := *g.Management
		c.System = &own
	}
	if !g.WebCertificates.Empty() {
		web := *g.WebCertificates
		c.Web = &web
	}
	// In a cluster of two, where the other member is on each interface:
	// the members speak VRRP there (D248).
	if len(s.Gateways) == 2 {
		for _, other := range s.Gateways {
			if other.UUID == uuid {
				continue
			}
			c.peerAddrs = map[string][]string{}
			for _, in := range other.Interfaces {
				c.peerAddrs[in.Label] = in.Addresses
			}
		}
	}
	for _, in := range s.Interfaces {
		out := Interface{Label: in.Label, VirtualRouter: in.VirtualRouter, Comment: in.Comment, Tags: in.Tags}
		for _, own := range g.Interfaces {
			if own.Label == in.Label {
				out.Addresses, out.Gateways, out.MTU = own.Addresses, own.Gateways, own.MTU
			}
		}
		c.Interfaces = append(c.Interfaces, out)
	}
	for _, v := range s.VirtualRouters {
		out := VirtualRouter{Name: v.Name, Comment: v.Comment, Tags: v.Tags}
		for _, own := range g.VirtualRouters {
			if own.Name == v.Name {
				out.StaticRoutes, out.NAT, out.BGP, out.OSPF = own.StaticRoutes, own.NAT, own.BGP, own.OSPF
			}
		}
		c.VirtualRouters = append(c.VirtualRouters, out)
	}
	c.settleBGP()
	for _, t := range s.TunnelInterfaces {
		out := TunnelInterface{ID: t.ID, VirtualRouter: t.VirtualRouter, MTU: t.MTU, Comment: t.Comment, Tags: t.Tags}
		for _, own := range g.TunnelInterfaces {
			if own.ID == t.ID {
				out.Addresses = own.Addresses
			}
		}
		c.TunnelInterfaces = append(c.TunnelInterfaces, out)
	}
	for _, l := range s.Loopbacks {
		out := Loopback{ID: l.ID, VirtualRouter: l.VirtualRouter, Comment: l.Comment, Tags: l.Tags}
		for _, own := range g.Loopbacks {
			if own.ID == l.ID {
				out.Addresses = own.Addresses
			}
		}
		c.Loopbacks = append(c.Loopbacks, out)
	}
	for _, v := range s.VPNConnections {
		out := v
		out.OutsideInterface, out.LocalAddress, out.LocalID, out.Auth.Local.Cert = "", "", model.ID{}, ""
		out.NAT = append([]NATRule(nil), v.NAT...)
		out.unplaced = true
		for _, own := range g.VPNConnections {
			if own.Name == v.Name {
				out.OutsideInterface, out.LocalAddress, out.LocalID, out.Auth.Local.Cert = own.OutsideInterface, own.LocalAddress, own.LocalID, own.LocalCert
				out.NAT = append(out.NAT, own.NAT...)
				out.unplaced = own.OutsideInterface == "" && own.LocalAddress == ""
			}
		}
		c.VPNConnections = append(c.VPNConnections, out)
	}
	return c
}

// with returns the file with one gateway's view put back: the common part
// is the view's, that gateway's section is made from the view, and the
// other gateways keep theirs, less what is for objects that are no longer
// there. s is not changed.
func (s *Shared) with(uuid, name string, c *Config) *Shared {
	out := &Shared{SchemaVersion: SharedVersion,
		IKEProfiles: c.IKEProfiles, IPsecProfiles: c.IPsecProfiles, Addresses: c.Addresses, Tags: c.Tags,
		PrefixLists: c.PrefixLists, RouteMaps: c.RouteMaps, BGPPeerProfiles: c.BGPPeerProfiles, BFDProfiles: c.BFDProfiles, ASPathLists: c.ASPathLists, CommunityLists: c.CommunityLists, ClusterAddresses: c.ClusterAddresses, LLDP: c.LLDP, SNMP: c.SNMP, Syslog: c.Syslog, Backups: c.Backups, Alerts: c.Alerts, Updates: c.Updates, AdminAuth: c.AdminAuth, LoginNotice: c.LoginNotice, LoginImages: c.LoginImages, Management: c.Management}
	own := Gateway{UUID: uuid, Name: name}
	if !c.System.Empty() {
		sys := *c.System
		own.Management = &sys
	}
	if !c.Web.Empty() {
		web := *c.Web
		own.WebCertificates = &web
	}
	labels, vrs, vpns := map[string]bool{}, map[string]bool{}, map[string]bool{}
	tunnels, loops := map[uint32]bool{}, map[uint32]bool{}
	failover := map[string]GatewayVPN{}
	for _, in := range c.Interfaces {
		labels[in.Label] = true
		out.Interfaces = append(out.Interfaces, Interface{Label: in.Label, VirtualRouter: in.VirtualRouter, Comment: in.Comment, Tags: in.Tags})
		if len(in.Addresses)+len(in.Gateways) > 0 || in.MTU != 0 {
			own.Interfaces = append(own.Interfaces, Interface{Label: in.Label, Addresses: in.Addresses, Gateways: in.Gateways, MTU: in.MTU})
		}
	}
	for _, v := range c.VirtualRouters {
		vrs[v.Name] = true
		out.VirtualRouters = append(out.VirtualRouters, VirtualRouter{Name: v.Name, Comment: v.Comment, Tags: v.Tags})
		if len(v.StaticRoutes)+len(v.NAT) > 0 || v.BGP != nil || v.OSPF != nil {
			own.VirtualRouters = append(own.VirtualRouters, VirtualRouter{Name: v.Name, StaticRoutes: v.StaticRoutes, NAT: v.NAT, BGP: v.BGP, OSPF: v.OSPF})
		}
	}
	for _, t := range c.TunnelInterfaces {
		tunnels[t.ID] = true
		out.TunnelInterfaces = append(out.TunnelInterfaces, TunnelInterface{ID: t.ID, VirtualRouter: t.VirtualRouter, MTU: t.MTU, Comment: t.Comment, Tags: t.Tags})
		if len(t.Addresses) > 0 {
			own.TunnelInterfaces = append(own.TunnelInterfaces, TunnelInterface{ID: t.ID, Addresses: t.Addresses})
		}
	}
	for _, l := range c.Loopbacks {
		loops[l.ID] = true
		out.Loopbacks = append(out.Loopbacks, Loopback{ID: l.ID, VirtualRouter: l.VirtualRouter, Comment: l.Comment, Tags: l.Tags})
		if len(l.Addresses) > 0 {
			own.Loopbacks = append(own.Loopbacks, Loopback{ID: l.ID, Addresses: l.Addresses})
		}
	}
	for _, v := range c.VPNConnections {
		vpns[v.Name] = true
		common, mine := v, GatewayVPN{Name: v.Name, OutsideInterface: v.OutsideInterface, LocalAddress: v.LocalAddress, LocalID: v.LocalID, LocalCert: v.Auth.Local.Cert}
		common.OutsideInterface, common.LocalAddress, common.LocalID, common.Auth.Local.Cert, common.NAT, common.unplaced = "", "", model.ID{}, "", nil, false
		for _, n := range v.NAT {
			if n.Type == NATPort {
				mine.NAT = append(mine.NAT, n)
			} else {
				common.NAT = append(common.NAT, n)
			}
		}
		// A Failover tunnel (D248) is one tunnel of the cluster: its end is
		// the same on every member, so saving one member's writes them all.
		if c.Failover(&v) {
			failover[v.Name] = mine
		}
		out.VPNConnections = append(out.VPNConnections, common)
		if mine.OutsideInterface != "" || mine.LocalAddress != "" || mine.LocalID != (model.ID{}) || mine.LocalCert != "" || len(mine.NAT) > 0 {
			own.VPNConnections = append(own.VPNConnections, mine)
		}
	}
	placed := false
	for _, g := range s.Gateways {
		if g.UUID == uuid {
			out.Gateways, placed = append(out.Gateways, own), true
			continue
		}
		// What another gateway holds for an object that is gone goes too.
		kept := Gateway{UUID: g.UUID, Name: g.Name, Management: g.Management, WebCertificates: g.WebCertificates}
		for _, in := range g.Interfaces {
			if labels[in.Label] {
				kept.Interfaces = append(kept.Interfaces, in)
			}
		}
		for _, v := range g.VirtualRouters {
			if vrs[v.Name] {
				kept.VirtualRouters = append(kept.VirtualRouters, v)
			}
		}
		// The Tunnel Interface of a Failover tunnel is one tunnel's: its
		// addresses are the same on every member (D251).
		same := map[uint32][]string{}
		for _, v := range c.VPNConnections {
			if _, ok := failover[v.Name]; !ok {
				continue
			}
			if t := c.Tunnel(v.TunnelInterface); t != nil {
				same[t.ID] = t.Addresses
			}
		}
		for _, t := range g.TunnelInterfaces {
			if _, ok := same[t.ID]; tunnels[t.ID] && !ok {
				kept.TunnelInterfaces = append(kept.TunnelInterfaces, t)
			}
		}
		for _, t := range c.TunnelInterfaces {
			if addrs, ok := same[t.ID]; ok && len(addrs) > 0 {
				kept.TunnelInterfaces = append(kept.TunnelInterfaces, TunnelInterface{ID: t.ID, Addresses: addrs})
			}
		}
		for _, l := range g.Loopbacks {
			if loops[l.ID] {
				kept.Loopbacks = append(kept.Loopbacks, l)
			}
		}
		had := map[string]bool{}
		for _, v := range g.VPNConnections {
			if !vpns[v.Name] {
				continue
			}
			if end, ok := failover[v.Name]; ok {
				v.OutsideInterface, v.LocalAddress, v.LocalID, v.LocalCert = end.OutsideInterface, end.LocalAddress, end.LocalID, end.LocalCert
			}
			had[v.Name] = true
			kept.VPNConnections = append(kept.VPNConnections, v)
		}
		for _, v := range c.VPNConnections {
			if end, ok := failover[v.Name]; ok && !had[v.Name] {
				end.NAT = nil
				kept.VPNConnections = append(kept.VPNConnections, end)
			}
		}
		out.Gateways = append(out.Gateways, kept)
	}
	if !placed {
		out.Gateways = append(out.Gateways, own)
	}
	return out
}
