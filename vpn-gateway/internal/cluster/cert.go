// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package cluster

import (
	"crypto/x509"

	"roswell-vpn-gateway/internal/identity"
)

func fingerprint(c *x509.Certificate) string { return identity.Fingerprint(c) }
func uuidOf(c *x509.Certificate) string      { return identity.UUIDOf(c) }
