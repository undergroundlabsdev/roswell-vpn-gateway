// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package cluster

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
)

// The fingerprint of the established gateway (D294). The established
// gateway shows it while it awaits the new member; the admin types it on
// the new member, which checks the certificate the other end shows against
// it before it says anything about the one-time password. Whoever poses as
// the established gateway then gets nothing to guess the password from.
//
// It is the first JoinCodeBytes bytes of the SHA-256 of the gateway
// certificate, in groups of four hexadecimal digits: 80 bits, far beyond
// making a certificate that matches it while a join is open.
const JoinCodeBytes = 10

// JoinCode is the fingerprint of a gateway certificate as an admin types it.
func JoinCode(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:JoinCodeBytes]))
	var groups []string
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:i+4])
	}
	return strings.Join(groups, "-")
}

// NormalJoinCode reads a fingerprint as typed: upper or lower case, with
// or without dashes, colons or spaces. It returns the digits, or an error.
func NormalJoinCode(s string) (string, error) {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch {
		case r >= '0' && r <= '9', r >= 'A' && r <= 'F':
			b.WriteRune(r)
		case r == '-', r == ':', r == ' ':
		default:
			return "", fmt.Errorf("the fingerprint contains %q. It must have %d digits 0 to 9 and A to F, as the other gateway shows it", r, 2*JoinCodeBytes)
		}
	}
	if b.Len() != 2*JoinCodeBytes {
		return "", fmt.Errorf("the fingerprint must have %d digits, as the other gateway shows it. This fingerprint has %d", 2*JoinCodeBytes, b.Len())
	}
	return b.String(), nil
}

// matchesJoinCode reports whether a certificate is the one the typed
// fingerprint names.
func matchesJoinCode(c *x509.Certificate, code string) bool {
	want, err := NormalJoinCode(code)
	if err != nil {
		return false
	}
	got, _ := NormalJoinCode(JoinCode(c))
	return got == want
}
