// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package model

import (
	"net/netip"
	"strings"
)

// Kind names an object type, as shown to the user.
type Kind string

const (
	KindInterface       Kind = "Interface"
	KindAddress         Kind = "Address"
	KindFQDN            Kind = "FQDN"
	KindTag             Kind = "Tag"
	KindIKEProfile      Kind = "IKE Crypto Profile"
	KindIPsecProfile    Kind = "IPSec Crypto Profile"
	KindTunnelInterface Kind = "Tunnel Interface"
	KindGateway         Kind = "IKE Gateway"
	KindTunnel          Kind = "IPSec Tunnel"
	KindCertificate     Kind = "Certificate"
	KindCA              Kind = "Certificate Authority"
	KindTrustedCA       Kind = "Trusted CA"
	KindSettings        Kind = "Settings"
)

// Ref identifies one object.
type Ref struct {
	Kind Kind
	Name string
}

func (r Ref) String() string { return string(r.Kind) + " " + r.Name }

// ---- lookups ------------------------------------------------------------------

func (m *Model) Address(name string) *Address {
	for i := range m.Addresses {
		if m.Addresses[i].Name == name {
			return &m.Addresses[i]
		}
	}
	return nil
}

func (m *Model) FQDN(name string) *FQDN {
	for i := range m.FQDNs {
		if m.FQDNs[i].Name == name {
			return &m.FQDNs[i]
		}
	}
	return nil
}

func (m *Model) Tag(name string) *Tag {
	for i := range m.Tags {
		if m.Tags[i].Name == name {
			return &m.Tags[i]
		}
	}
	return nil
}

func (m *Model) IKEProfile(name string) *IKEProfile {
	for i := range m.IKEProfiles {
		if m.IKEProfiles[i].Name == name {
			return &m.IKEProfiles[i]
		}
	}
	return nil
}

func (m *Model) IPsecProfile(name string) *IPsecProfile {
	for i := range m.IPsecProfiles {
		if m.IPsecProfiles[i].Name == name {
			return &m.IPsecProfiles[i]
		}
	}
	return nil
}

func (m *Model) TunnelInterface(name string) *TunnelInterface {
	for i := range m.TunnelInterfaces {
		if m.TunnelInterfaces[i].Name == name {
			return &m.TunnelInterfaces[i]
		}
	}
	return nil
}

func (m *Model) Gateway(name string) *Gateway {
	for i := range m.Gateways {
		if m.Gateways[i].Name == name {
			return &m.Gateways[i]
		}
	}
	return nil
}

func (m *Model) Tunnel(name string) *Tunnel {
	for i := range m.Tunnels {
		if m.Tunnels[i].Name == name {
			return &m.Tunnels[i]
		}
	}
	return nil
}

func (m *Model) TrustedCA(name string) *TrustedCA {
	for i := range m.TrustedCAs {
		if m.TrustedCAs[i].Name == name {
			return &m.TrustedCAs[i]
		}
	}
	return nil
}

// TunnelsOf lists the tunnels that use a gateway, in model order.
func (m *Model) TunnelsOf(gateway string) []*Tunnel {
	var out []*Tunnel
	for i := range m.Tunnels {
		if m.Tunnels[i].Gateway == gateway {
			out = append(out, &m.Tunnels[i])
		}
	}
	return out
}

// ---- "used by" -------------------------------------------------------------------

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- address helpers ------------------------------------------------------------

// ParseProxyEntry splits "10.0.0.0/8[tcp/443]" into prefix and suffix.
func ParseProxyEntry(s string) (netip.Prefix, string, bool) {
	base, suffix := s, ""
	if i := strings.IndexByte(s, '['); i >= 0 {
		base, suffix = s[:i], s[i:]
	}
	if p, err := netip.ParsePrefix(base); err == nil {
		return p, suffix, true
	}
	if a, err := netip.ParseAddr(base); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), suffix, true
	}
	return netip.Prefix{}, "", false
}

// DefaultProxyID is what an empty Proxy ID side means for a gateway's
// address family (SPEC §5): "any" in each family the gateway carries.
func DefaultProxyID(family string) []string {
	switch family {
	case "ipv4":
		return []string{"0.0.0.0/0"}
	case "ipv6":
		return []string{"::/0"}
	}
	return []string{"0.0.0.0/0", "::/0"}
}

// IsRawAddress reports whether s is typed as a raw address rather than an
// object name: it starts with a digit or '[', or contains ':' (SPEC §6.13).
func IsRawAddress(s string) bool {
	if s == "" {
		return false
	}
	c := s[0]
	return (c >= '0' && c <= '9') || c == '[' || strings.Contains(s, ":")
}
