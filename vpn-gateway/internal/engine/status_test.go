// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import "testing"

// What strongSwan 6.1.0 printed on the lab gateway.
const listing = `site-b: #1, ESTABLISHED, IKEv2, 884d24171080d4f2_i* b9b82a59b9960fde_r
  local  'gw1.lab.test' @ 192.0.2.1[500]
  remote 'gw2.lab.test' @ 192.0.2.3[500]
  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/ECP_256
  established 754s ago, rekeying in 26959s
  site-b: #2, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
    installed 12s ago, rekeying in 3280s, expires in 3949s
    in  c00fbd97 (-|0x00000001),   1560 bytes,    25 packets,     0s ago
    out cd307e80 (-|0x00000001),   2520 bytes,    25 packets,     0s ago
    local  0.0.0.0/0 ::/0
    remote 0.0.0.0/0 ::/0
old-v1: #7, ESTABLISHED, IKEv1, 129416af78f4404d_i* 93beb18cd579b294_r
  local  '192.0.2.1' @ 192.0.2.1[500]
  remote '192.0.2.9' @ 192.0.2.9[500]
  established 4000s ago, reauthentication in 100s
  old-v1-1: #22, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256
    in  c1d2da21,    100 bytes,     1 packets
    out cab58395,    200 bytes,     2 packets
  old-v1-2: #23, reqid 2, INSTALLED, TUNNEL, ESP:AES_GCM_16-256
    in  c1d2da22,     50 bytes,     1 packets
    out cab58396,     60 bytes,     1 packets
trying: #9, CONNECTING, IKEv2, 249116e1b71b9961_i* 0000000000000000_r
  local  '%any' @ 192.0.2.1[500]
  remote '%any' @ 192.0.2.50[500]
`

func TestParseSAs(t *testing.T) {
	s := parseSAs(listing)
	if len(s) != 3 {
		t.Fatalf("%d connections", len(s))
	}
	b := s["site-b"]
	if b.state != "ESTABLISHED" || b.ike != "IKEv2" || b.local != "gw1.lab.test" || b.remote != "gw2.lab.test" ||
		b.since != 754 || b.installed != 1 || b.in != 1560 || b.out != 2520 {
		t.Fatalf("%+v", b)
	}
	// Two children: both counted, their traffic added up.
	if v := s["old-v1"]; v.installed != 2 || v.in != 150 || v.out != 260 || v.ike != "IKEv1" {
		t.Fatalf("%+v", v)
	}
	// The address the peer is reached at: one of its addresses (D300).
	if b.remoteAddr != "192.0.2.3" || s["trying"].remoteAddr != "192.0.2.50" {
		t.Fatalf("%q %q", b.remoteAddr, s["trying"].remoteAddr)
	}
	if v6 := parseSAs("p1-lab-v6: #3, ESTABLISHED, IKEv2, 761c93b5e1e07639_i* 0000000000000001_r\n  remote '%any' @ fd00:7ac0:face:3101::764c[4500]\n")["p1-lab-v6"]; v6 == nil || v6.remoteAddr != "fd00:7ac0:face:3101::764c" {
		t.Fatalf("%+v", v6)
	}
	if c := s["trying"]; c.state != "CONNECTING" || c.installed != 0 {
		t.Fatalf("%+v", c)
	}
	if len(parseSAs("")) != 0 {
		t.Fatal("an empty listing gave connections")
	}
}

func TestAgo(t *testing.T) {
	for sec, want := range map[int]string{1: "1 second", 59: "59 seconds", 60: "1 minute", 754: "12 minutes", 3600: "1 hour", 90000: "1 day", 400000: "4 days"} {
		if got := ago(sec); got != want {
			t.Errorf("%d: %q, want %q", sec, got, want)
		}
	}
}
