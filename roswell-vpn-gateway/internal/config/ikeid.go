// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"fmt"
	"net/netip"
	"strings"

	"roswell-vpn-gateway/internal/model"
)

// MaxIKEID is the longest identity a VPN Connection can have.
const MaxIKEID = 255

// CheckIKEID checks a Local or Peer ID (D293): its type is one there is,
// its value is of that type, and it holds no character that strongSwan's
// configuration gives a meaning to. An empty value is the default (the
// Local Address, or any identity of the peer) and is right. It returns
// what is wrong, or "".
func CheckIKEID(id model.ID) string {
	if id.Value == "" {
		if id.Type != "" && !knownIDType(id.Type) {
			return "the type must be IPv4, IPv6, FQDN, email, DN or key-ID"
		}
		return ""
	}
	if len(id.Value) > MaxIKEID {
		return fmt.Sprintf("at most %d characters", MaxIKEID)
	}
	for _, r := range id.Value {
		if r < 0x20 || r == 0x7f {
			return "it contains a control character, for example a line break or a tab"
		}
		if strings.ContainsRune("\"{}#\\", r) {
			return fmt.Sprintf("it contains %q. An identity cannot have this character here", r)
		}
	}
	if strings.TrimSpace(id.Value) != id.Value {
		return "it starts or ends with a space"
	}
	switch id.Type {
	case "":
		// strongSwan works the type out from the value.
	case "fqdn":
		if msg := model.CheckFQDN(id.Value); msg != "" {
			return msg
		}
	case "ipv4", "ipv6":
		a, err := netip.ParseAddr(id.Value)
		if err != nil || a.Is4() != (id.Type == "ipv4") || a.Zone() != "" {
			return fmt.Sprintf("%q is not an %s address", id.Value, map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}[id.Type])
		}
	case "email":
		at := strings.LastIndexByte(id.Value, '@')
		if at <= 0 || at == len(id.Value)-1 || strings.ContainsRune(id.Value, ' ') {
			return "an email identity must have the format gw1@example.net"
		}
	case "dn":
		if !strings.Contains(id.Value, "=") {
			return `a Distinguished Name looks like "C=US, O=Example, CN=gw1"`
		}
	case "keyid":
	default:
		return "the type must be IPv4, IPv6, FQDN, email, DN or key-ID"
	}
	return ""
}

func knownIDType(t string) bool {
	switch t {
	case "ipv4", "ipv6", "fqdn", "email", "dn", "keyid":
		return true
	}
	return false
}
