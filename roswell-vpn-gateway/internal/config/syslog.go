// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"net/netip"
	"regexp"
)

// Syslog sends the gateway's log, the audit record included, to up to two
// servers (D319). It is the cluster's: each member sends its own log to
// the same servers.
type Syslog struct {
	Enabled bool           `yaml:"enabled,omitempty"`
	Servers []SyslogServer `yaml:"servers,omitempty"`
}

// SyslogServer is one server.
type SyslogServer struct {
	// Address is an IP address or a host name.
	Address string `yaml:"address" json:"address"`
	// Port: 6514 for TLS, 514 for TCP and UDP when not given.
	Port int `yaml:"port,omitempty" json:"port,omitempty"`
	// Transport is tls (the default), tcp or udp.
	Transport string `yaml:"transport,omitempty" json:"transport,omitempty"`
	// TrustedCA (TLS): the PKI's trusted CA the server's certificate must
	// come from. Name: the name that certificate must carry; Address when
	// not given.
	TrustedCA string `yaml:"trusted_ca,omitempty" json:"trusted_ca,omitempty"`
	Name      string `yaml:"name,omitempty" json:"name,omitempty"`
}

// Transports.
const (
	SyslogTLS = "tls"
	SyslogTCP = "tcp"
	SyslogUDP = "udp"
)

// MaxSyslogServers is how many servers may be named.
const MaxSyslogServers = 2

// On reports whether the log is sent.
func (s *Syslog) On() bool { return s != nil && s.Enabled && len(s.Servers) > 0 }

// TransportOf, PortOf and NameOf give the values with the defaults
// written out.
func (s SyslogServer) TransportOf() string {
	if s.Transport == "" {
		return SyslogTLS
	}
	return s.Transport
}
func (s SyslogServer) PortOf() int {
	switch {
	case s.Port != 0:
		return s.Port
	case s.TransportOf() == SyslogTLS:
		return 6514
	}
	return 514
}
func (s SyslogServer) NameOf() string {
	if s.Name == "" {
		return s.Address
	}
	return s.Name
}

var syslogHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$`)

// syslogAddress reports whether s is an IP address or a host name.
func syslogAddress(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	return len(s) <= 253 && syslogHost.MatchString(s)
}

func (c *Config) validateSyslog(ps *problems) {
	s := c.Syslog
	if s == nil {
		return
	}
	const where = "Syslog"
	if s.Enabled && len(s.Servers) == 0 {
		ps.add(where, "it is enabled, but it has no server to send to")
	}
	if len(s.Servers) > MaxSyslogServers {
		ps.add(where, "the maximum is two servers")
	}
	for _, v := range s.Servers {
		sw := where + " server " + v.Address
		if !syslogAddress(v.Address) {
			ps.add(sw, "%q is not an address or a host name", v.Address)
		}
		if v.Port < 0 || v.Port > 65535 {
			ps.add(sw, "the port must be a number from 1 to 65535")
		}
		switch v.TransportOf() {
		case SyslogTLS:
			if v.TrustedCA == "" {
				ps.add(sw, "TLS must have a trusted CA: the CA that signed the certificate of the server")
			}
			if v.Name != "" && !syslogAddress(v.Name) {
				ps.add(sw, "%q is not a name that a certificate can have", v.Name)
			}
		case SyslogTCP, SyslogUDP:
		default:
			ps.add(sw, "the transport must be tls, tcp or udp")
		}
	}
}
