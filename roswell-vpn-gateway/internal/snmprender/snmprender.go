// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package snmprender writes the SNMP daemon's configuration (D244): SNMP
// version 3 only, read only, every user authenticated and encrypted. No
// community, so versions 1 and 2c are answered by nobody.
package snmprender

import (
	"fmt"
	"strings"

	"roswell-vpn-gateway/internal/config"
)

var (
	auth = map[string]string{config.SNMPAuthSHA256: "SHA-256", config.SNMPAuthSHA384: "SHA-384", config.SNMPAuthSHA512: "SHA-512"}
	priv = map[string]string{config.SNMPPrivAES128: "AES", config.SNMPPrivAES256: "AES-256"}
)

// Render returns the file, and false when SNMP does not run.
func Render(c *config.Config) (string, bool) {
	s := c.SNMP
	if !s.On() {
		return "", false
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Written by the Roswell VPN Gateway from its configuration. Do not edit:")
	w("# it is written again at the next commit.")
	// The management interfaces are in the default routing instance, and so
	// is this socket; the packet filter says which of them, and who.
	w("agentAddress udp:161,udp6:161")
	if s.Contact != "" {
		w("sysContact %s", s.Contact)
	}
	if s.Location != "" {
		w("sysLocation %s", s.Location)
	}
	// The routing daemon's own SNMP module joins here as a sub-agent (D246),
	// over a socket that only root and the routing daemon's group may use.
	w("master agentx")
	w("agentXSocket /var/agentx/master")
	w("agentXPerms 0660 0750 root frr")
	// The whole tree, to read; nothing can be set.
	w("view all included .1")
	for _, u := range s.Users {
		w("createUser %s %s \"%s\" %s \"%s\"", u.Name, auth[u.AuthOf()], u.AuthPassword, priv[u.PrivacyOf()], u.PrivacyPassword)
		w("rouser %s priv -V all", u.Name)
	}
	return b.String(), true
}
