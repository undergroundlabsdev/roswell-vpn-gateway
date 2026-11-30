// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package totp

import (
	"strings"
	"testing"
	"time"
)

// The test vectors of RFC 6238, appendix B, for SHA-1 (8 digits there;
// the last 6 are what this package produces).
func TestRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{
		59:          "287082",
		1111111109:  "081804",
		1111111111:  "050471",
		1234567890:  "005924",
		2000000000:  "279037",
		20000000000: "353130",
	} {
		if got := Code(secret, Step(time.Unix(unix, 0))); got != want {
			t.Errorf("at %d: %s, want %s", unix, got, want)
		}
	}
}

func TestVerify(t *testing.T) {
	secret, err := NewSecret()
	if err != nil || len(secret) != SecretBytes {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	code := Code(secret, Step(now))
	step, ok := Verify(secret, code, now, 0)
	if !ok || step != Step(now) {
		t.Fatal("the current code was refused")
	}
	// Used once: refused the second time, also from a neighbouring step.
	if _, ok := Verify(secret, code, now, step); ok {
		t.Fatal("a code was accepted twice")
	}
	if _, ok := Verify(secret, code, now.Add(Period), step); ok {
		t.Fatal("a used code was accepted in the next step")
	}
	// A clock one step apart is tolerated; two steps is not.
	if _, ok := Verify(secret, code, now.Add(Period), 0); !ok {
		t.Fatal("one step of clock difference was refused")
	}
	if _, ok := Verify(secret, code, now.Add(2*Period), 0); ok {
		t.Fatal("a code two steps old was accepted")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "000000 1"} {
		if _, ok := Verify(secret, bad, now, 0); ok && bad != code {
			t.Errorf("%q accepted", bad)
		}
	}
	// Spaces, as authenticator apps print them, are ignored.
	if _, ok := Verify(secret, code[:3]+" "+code[3:], now, 0); !ok {
		t.Fatal("a code with a space was refused")
	}
}

func TestURI(t *testing.T) {
	u := URI("Roswell VPN Gateway", "alice", []byte("12345678901234567890"))
	for _, want := range []string{"otpauth://totp/Roswell%20VPN%20Gateway:alice?", "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "digits=6", "period=30", "issuer=Roswell+VPN+Gateway"} {
		if !strings.Contains(u, want) {
			t.Errorf("%s lacks %s", u, want)
		}
	}
}
