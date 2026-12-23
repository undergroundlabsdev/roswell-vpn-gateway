// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package model is the gateway's vocabulary of IKE and IPsec, kept from
// swanctl-tui (D296): the crypto profiles and their checks, the algorithm
// catalogue and the built-in profiles, IKE identities and authentication,
// and the IKE Gateway and IPSec Tunnel that package render writes as
// swanctl configuration. The gateway's configuration is package config;
// vpnrender translates each VPN Connection into this model, in memory, and
// nothing here is read from or written to a file of its own. Parse reads
// the conformance suite's model files (SPEC §12).
package model

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// SchemaVersion is the model format this build reads and writes.
const SchemaVersion = 1

// ManagedHeader starts every file swanctl-tui generates; files without it
// are never touched (SPEC §2.1).
const ManagedHeader = "# MANAGED BY swanctl-tui — do not edit. Changes will be overwritten."

// Model is the whole configuration.
type Model struct {
	SchemaVersion    int               `yaml:"schema_version"`
	Interfaces       []Interface       `yaml:"interfaces,omitempty"`
	Addresses        []Address         `yaml:"addresses,omitempty"`
	FQDNs            []FQDN            `yaml:"fqdns,omitempty"`
	Tags             []Tag             `yaml:"tags,omitempty"`
	IKEProfiles      []IKEProfile      `yaml:"ike_profiles,omitempty"`
	IPsecProfiles    []IPsecProfile    `yaml:"ipsec_profiles,omitempty"`
	Certificates     []map[string]any  `yaml:"certificates,omitempty"` // reserved: certificates live on disk (SPEC §8, D25)
	CAs              []map[string]any  `yaml:"cas,omitempty"`          // reserved: signing CAs live in /etc/swanctl-tui/ca
	TrustedCAs       []TrustedCA       `yaml:"trusted_cas,omitempty"`  // settings for trusted CAs (CRL/OCSP URIs)
	TunnelInterfaces []TunnelInterface `yaml:"tunnel_interfaces,omitempty"`
	Gateways         []Gateway         `yaml:"gateways,omitempty"`
	Tunnels          []Tunnel          `yaml:"tunnels,omitempty"`
	Settings         Settings          `yaml:"settings,omitempty"`

	// Extensions: other implementations may add keys under "x-" (SPEC §2.2).
	Extra map[string]any `yaml:",inline"`
}

// Interface is a local network interface VPNs may use (Device → Outside Interfaces).
type Interface struct {
	Name        string   `yaml:"name"`
	Enabled     bool     `yaml:"enabled"`
	Description string   `yaml:"description,omitempty"`
	Label       string   `yaml:"label,omitempty"`     // "Public" / "Private", display only
	LastSeen    []string `yaml:"last_seen,omitempty"` // addresses when last seen
}

// Address is a named host or network (Objects → Addresses).
type Address struct {
	Name    string   `yaml:"name"`
	Value   string   `yaml:"value"`
	Comment string   `yaml:"comment,omitempty"`
	Tags    []string `yaml:"tags,omitempty"`
}

// FQDN is a named hostname, usable only as a gateway peer.
type FQDN struct {
	Name    string   `yaml:"name"`
	Value   string   `yaml:"value"`
	Comment string   `yaml:"comment,omitempty"`
	Tags    []string `yaml:"tags,omitempty"`
}

// Tag is an organizational label; never rendered to swanctl.
type Tag struct {
	Name    string `yaml:"name"`
	Color   string `yaml:"color"`
	Comment string `yaml:"comment,omitempty"`
}

// DPD is dead peer detection, part of the Phase 1 profile.
type DPD struct {
	Enabled  bool     `yaml:"enabled"`
	Interval Duration `yaml:"interval,omitempty"`
	// Timeout is IKEv1's (D328): read so that configurations of earlier
	// releases load, rendered only for IKEv1, no longer in the built-ins
	// or the web form (D333).
	Timeout Duration `yaml:"timeout,omitempty"`
	Action  string   `yaml:"action,omitempty"` // clear | restart | hold
}

// IKEProfile is an IKE Crypto Profile (Phase 1).
type IKEProfile struct {
	Name          string   `yaml:"name"`
	Version       int      `yaml:"version"` // 2, 1, or 0 = IKEv2 preferred
	Encryption    []string `yaml:"encryption"`
	Integrity     []string `yaml:"integrity,omitempty"`
	PRF           []string `yaml:"prf,omitempty"`
	DH            []string `yaml:"dh"`
	AdditionalKE  []string `yaml:"additional_ke,omitempty"` // post-quantum ML-KEM, RFC 9370 (IKEv2)
	PQRequired    bool     `yaml:"pq_required,omitempty"`   // refuse peers without it (default: optional)
	Lifetime      Duration `yaml:"lifetime"`
	Reauth        Duration `yaml:"reauth,omitempty"`
	NATTraversal  bool     `yaml:"nat_traversal"`         // informational: strongSwan always allows NAT-T
	ForceEncap    bool     `yaml:"force_encap,omitempty"` // force UDP encapsulation (encap = yes)
	Fragmentation bool     `yaml:"fragmentation"`
	DPD           DPD      `yaml:"dpd"`
	Aggressive    bool     `yaml:"aggressive,omitempty"` // IKEv1 only, unsafe
	Comment       string   `yaml:"comment,omitempty"`
	Tags          []string `yaml:"tags,omitempty"`

	Builtin bool `yaml:"-"`
}

// AntiReplay is the Phase 2 replay protection setting.
type AntiReplay struct {
	Enabled bool `yaml:"enabled"`
	Window  int  `yaml:"window,omitempty"`
}

// IPsecProfile is an IPSec Crypto Profile (Phase 2).
type IPsecProfile struct {
	Name       string   `yaml:"name"`
	Protocol   string   `yaml:"protocol"` // esp | ah
	Encryption []string `yaml:"encryption,omitempty"`
	Integrity  []string `yaml:"integrity,omitempty"`
	PFSDH      string   `yaml:"pfs_dh,omitempty"` // "" = no PFS
	// AdditionalKE and PQRequired are the post-quantum key exchange of a
	// rekey, after the PFS group (RFC 9370 in CREATE_CHILD_SA, D333), as
	// the IKE profile has them for the IKE SA.
	AdditionalKE []string `yaml:"additional_ke,omitempty"`
	PQRequired   bool     `yaml:"pq_required,omitempty"`
	Lifetime     Duration `yaml:"lifetime"`
	// LifeBytes / LifePackets: no longer supported (D45: IPSec lifetimes are
	// time only). Read so older model files load; never rendered; a
	// profile that still has them gets a warning, and saving it drops them.
	LifeBytes   uint64     `yaml:"life_bytes,omitempty"`
	LifePackets uint64     `yaml:"life_packets,omitempty"`
	AntiReplay  AntiReplay `yaml:"anti_replay"`
	CopyDF      bool       `yaml:"copy_df"`
	CopyTOS     bool       `yaml:"copy_tos"`            // ECN and DSCP inner → outer
	DSCP        string     `yaml:"copy_dscp,omitempty"` // override: out | in | yes | no
	Comment     string     `yaml:"comment,omitempty"`
	Tags        []string   `yaml:"tags,omitempty"`

	Builtin bool `yaml:"-"`
}

// TunnelInterface is a route-based XFRM interface (SPEC §7).
type TunnelInterface struct {
	Name     string `yaml:"name"`
	IfID     uint32 `yaml:"if_id"`
	Address  string `yaml:"address,omitempty"`  // IPv4 CIDR
	Address6 string `yaml:"address6,omitempty"` // IPv6 CIDR
	MTU      int    `yaml:"mtu,omitempty"`
	Device   string `yaml:"device,omitempty"` // underlying interface
	// VirtualRouter is the Virtual Router (Linux VRF) the interface is in;
	// "" is the built-in default (the main routing table).
	VirtualRouter string   `yaml:"virtual_router,omitempty"`
	Description   string   `yaml:"description,omitempty"`
	Tags          []string `yaml:"tags,omitempty"`
}

// LocalAddress is the gateway's local IP and the interface carrying it.
type LocalAddress struct {
	Interface string `yaml:"interface,omitempty"`
	IP        string `yaml:"ip"` // or "%any"
}

// AuthSide is one direction's authentication method and credential.
type AuthSide struct {
	Method string `yaml:"method"`         // psk | certificate
	Cert   string `yaml:"cert,omitempty"` // local: our certificate; peer: pinned peer certificate
	CA     string `yaml:"ca,omitempty"`   // peer: trusted CA the peer's certificate must chain to
}

// TrustedCA holds settings for a trusted CA certificate in x509ca: the
// URIs strongSwan uses to check revocation (rendered as authorities).
type TrustedCA struct {
	Name     string   `yaml:"name"`
	CRLURIs  []string `yaml:"crl_uris,omitempty"`
	OCSPURIs []string `yaml:"ocsp_uris,omitempty"`
	Comment  string   `yaml:"comment,omitempty"`
}

// Auth is the gateway's authentication (SPEC §4).
type Auth struct {
	Local AuthSide `yaml:"local"`
	Peer  AuthSide `yaml:"peer"`
	PSK   string   `yaml:"psk,omitempty"`
	// PeerPSK is the key the peer authenticates with, when it has one of
	// its own (D301, IKEv2): PSK is then the key this gateway sends.
	PeerPSK string `yaml:"peer_psk,omitempty"`
}

// ID is a local or peer identity.
type ID struct {
	Type  string `yaml:"type,omitempty"` // ipv4 | ipv6 | fqdn | email | dn | keyid
	Value string `yaml:"value,omitempty"`
}

// Certificate send policies (strongSwan send_cert).
const (
	SendAlways  = "always"
	SendIfAsked = "ifasked" // strongSwan's default
	SendNever   = "never"
)

// CertOptions are the gateway's certificate exchange options (SPEC §4).
// Intermediate CAs are always sent with our certificate when strongSwan
// has them loaded; the root never is (DECISIONS I26).
type CertOptions struct {
	Send        string `yaml:"send,omitempty"`         // always | ifasked (default) | never
	RequestPeer *bool  `yaml:"request_peer,omitempty"` // send certificate requests (default yes)
}

// RequestsPeer reports whether certificate requests are sent (default yes).
func (c CertOptions) RequestsPeer() bool { return c.RequestPeer == nil || *c.RequestPeer }

// IDs are the gateway's identities.
type IDs struct {
	Local ID `yaml:"local,omitempty"`
	Peer  ID `yaml:"peer,omitempty"`
}

// Gateway is an IKE Gateway.
type Gateway struct {
	Name          string       `yaml:"name"`
	Enabled       *bool        `yaml:"enabled,omitempty"`
	AddressFamily string       `yaml:"address_family,omitempty"` // ipv4 | ipv6 | dual (default)
	LocalAddress  LocalAddress `yaml:"local_address"`
	PeerAddress   string       `yaml:"peer_address"` // raw IP, Address/FQDN object name, or "dynamic"
	// OtherPeers are the peer's other addresses, from which it may start
	// the negotiation too (D300); the gateway starts it with PeerAddress.
	OtherPeers []string    `yaml:"other_peer_addresses,omitempty"`
	IKEProfile string      `yaml:"ike_profile"`
	Auth       Auth        `yaml:"auth"`
	IDs        IDs         `yaml:"ids,omitempty"`
	Certs      CertOptions `yaml:"certificates,omitempty"`
	LocalPort  int         `yaml:"local_port,omitempty"`
	RemotePort int         `yaml:"remote_port,omitempty"`
	Comment    string      `yaml:"comment,omitempty"`
	Tags       []string    `yaml:"tags,omitempty"`
	// PeerSignatures, when set, is what the peer's certificate and IKE
	// signature must be, as strongSwan's remote auth says it
	// ("mldsa87-identity"); empty: any (D346). Set by the renderer's
	// caller, never read from a file.
	PeerSignatures string `yaml:"-"`
}

// MLDSAPeerAny and MLDSAPeer87 are the constraints on the peer of a VPN
// Connection whose own certificate is ML-DSA (D346), in strongSwan 6.2's
// words for remote auth: every signature in the peer's chain and its IKE
// signature ML-DSA of any level, or ML-DSA-87 alone under a CNSA 2.0
// profile. ML-DSA signs pure, with the "identity" hash.
const (
	MLDSAPeerAny = "mldsa44-identity-mldsa65-identity-mldsa87-identity"
	MLDSAPeer87  = "mldsa87-identity"
)

// CNSA2 reports whether an IKE Crypto Profile is a CNSA 2.0 one (D346): it
// requires ML-KEM-1024, CNSA 2.0's key establishment, as the built-in
// p1-NSA-CNSA2-GCM-256 and every copy of it do. Profiles carry no mark of
// the one they were copied from, so what they require decides.
func (p *IKEProfile) CNSA2() bool {
	if p == nil || !p.PQRequired {
		return false
	}
	for _, k := range p.AdditionalKE {
		if k == "mlkem1024" {
			return true
		}
	}
	return false
}

// Negotiation modes of an IPSec Tunnel.
const (
	NegInitiate = "initiate"
	NegOnDemand = "on_demand"
	NegWait     = "wait"
)

// Tunnel is an IPSec Tunnel.
type Tunnel struct {
	Name            string   `yaml:"name"`
	Enabled         *bool    `yaml:"enabled,omitempty"`
	Gateway         string   `yaml:"gateway"`
	IPsecProfile    string   `yaml:"ipsec_profile"`
	TunnelInterface string   `yaml:"tunnel_interface"`
	ProxyIDLocal    []string `yaml:"proxy_id_local"`
	ProxyIDRemote   []string `yaml:"proxy_id_remote"`
	Negotiation     string   `yaml:"negotiation"`
	// InstallRoutes adds kernel routes for the Remote Proxy IDs through the
	// Tunnel Interface (D30; not for the default "any" side).
	InstallRoutes bool     `yaml:"install_routes,omitempty"`
	Description   string   `yaml:"description,omitempty"`
	Tags          []string `yaml:"tags,omitempty"`
}

// Settings are device-wide options.
type Settings struct {
	Theme   string   `yaml:"theme,omitempty"`
	Refresh Duration `yaml:"refresh,omitempty"`
	// ShowLegacy offered IKEv1 and aggressive mode in the IKE profile
	// editor (SPEC §14.5). Neither is offered any more (D328); the setting
	// is read and has no effect.
	ShowLegacy bool `yaml:"show_legacy,omitempty"`
}

// IsEnabled reports whether the gateway is enabled (default true).
func (g *Gateway) IsEnabled() bool { return g.Enabled == nil || *g.Enabled }

// IsEnabled reports whether the tunnel is enabled (default true).
func (t *Tunnel) IsEnabled() bool { return t.Enabled == nil || *t.Enabled }

// Bool returns a pointer, for the Enabled fields.
func Bool(b bool) *bool { return &b }

// Duration is a time span written the way strongSwan does ("8h", "30m", "1d").
type Duration time.Duration

// D converts to time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) String() string {
	t := time.Duration(d)
	switch {
	case t == 0:
		return "0s"
	case t%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", t/(24*time.Hour))
	case t%time.Hour == 0:
		return fmt.Sprintf("%dh", t/time.Hour)
	case t%time.Minute == 0:
		return fmt.Sprintf("%dm", t/time.Minute)
	}
	return fmt.Sprintf("%ds", t/time.Second)
}

// ParseDuration accepts strongSwan style ("8h", "1d", "90" = seconds) and Go
// style ("1h30m").
func ParseDuration(s string) (Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if n, err := strconv.ParseUint(s, 10, 64); err == nil {
		return Duration(time.Duration(n) * time.Second), nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseUint(strings.TrimSuffix(s, "d"), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("duration %q is not valid", s)
		}
		return Duration(time.Duration(n) * 24 * time.Hour), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("duration %q is not valid (use, for example, 30m, 8h or 1d)", s)
	}
	return Duration(d), nil
}

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseDuration(n.Value)
	if err != nil {
		return err
	}
	*d = v
	return nil
}
