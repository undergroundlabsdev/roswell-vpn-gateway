// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

// The gateway's domain name (D376): with its host name, it makes the full
// name, which /etc/hosts gives on the line of 127.0.1.1, as the setup
// wizard writes it, and which the gateway's own web certificate contains
// (D355).

// ValidDomain reports whether d can be the domain of a gateway: one or
// more parts of lower-case letters, digits and dashes, with dots between
// them, at most 253 characters. The setup wizard takes the same.
func ValidDomain(d string) bool { return validHostName(d, false) }

func (s *System) validateDomain(ps *problems, where string) {
	if s.Domain != "" && s.NoDomain {
		ps.add(where, "domain and no_domain cannot be set together. Remove one of them")
	}
	switch {
	case s.Domain == "":
	case !ValidDomain(s.Domain):
		ps.add(where, "domain name %q: use parts of lower-case letters, digits and dashes, with dots between the parts (for example, example.com)", s.Domain)
	case s.Hostname != "" && len(s.Hostname)+1+len(s.Domain) > 253:
		ps.add(where, "the full name %s.%s is longer than 253 characters. Use a shorter domain name", s.Hostname, s.Domain)
	}
}
