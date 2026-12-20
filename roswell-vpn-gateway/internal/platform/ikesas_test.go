// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"fmt"
	"testing"
)

// As swanctl --list-sas prints it (strongSwan 6, swanctl/commands/list_sas.c):
// an identity that is a distinguished name, IPv6, an SA still connecting,
// and CHILD SAs below, which are not IKE SAs.
const listSAs = `site-b: #12, ESTABLISHED, IKEv2, 2d6c1b8b0b1c4f6e_i* 9a0e1f3c2b4d5a6e_r
  local  'C=US, O=Lab, CN=roswell-gw1.lab.test' @ 172.30.104.11[4500]
  remote 'C=US, O=Lab, CN=it's @ siteb' @ 172.30.104.13[4500]
  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/ECP_384
  established 1234s ago, rekeying in 12345s
  site-b: #34, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256
    installed 100s ago, rekeying in 3000s, expires in 3500s
    in  c1d2e3f4 (-|0x00000011),  10 bytes,     1 packets
    out c5d6e7f8 (-|0x00000011),  20 bytes,     1 packets
    local  0.0.0.0/0 ::/0
    remote 0.0.0.0/0 ::/0
p1-lab-v6: #3, CONNECTING, IKEv2, 11aa22bb33cc44dd_i* 0000000000000000_r
  local  '%any' @ fd00:db8:cafe:3104::12[500]
  remote '%any' @ fd00:db8:cafe:3104::1[500]
pq-test: #7, DELETING, IKEv2, 01_i 02_r*
  local  'gw3' @ 198.18.8.11[4500]
  remote 'peer' @ %any[4500]
`

func TestParseIKESAs(t *testing.T) {
	sas := ParseIKESAs(listSAs)
	// The identity the peer proved, a distinguished name with a quote.
	for i, want := range []string{"C=US, O=Lab, CN=it's @ siteb", "%any", "peer"} {
		if sas[i].RemoteID != want {
			t.Errorf("remote identity %q, not %q", sas[i].RemoteID, want)
		}
		sas[i].RemoteID = ""
	}
	got := fmt.Sprint(sas)
	want := "[{12 site-b ESTABLISHED 172.30.104.11 172.30.104.13  true 2d6c1b8b0b1c4f6e 1} {3 p1-lab-v6 CONNECTING fd00:db8:cafe:3104::12 fd00:db8:cafe:3104::1  true 11aa22bb33cc44dd 0} {7 pq-test DELETING 198.18.8.11 invalid IP  false 01 0}]"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if sas := ParseIKESAs("no tunnels\n"); len(sas) != 0 {
		t.Fatal(sas)
	}
}

// Who started an IKE SA, and its CHILD SAs, as gw1 listed roswell-iso's
// two on 2026-12-09 (D355): one the peer started, with its CHILD SA, and
// one gw1 started, without.
func TestParseIKESAsInitiatorAndChildren(t *testing.T) {
	const two = `roswell-iso: #12, ESTABLISHED, IKEv2, 43ac6df9f4d3e552_i ba192e7301b3bd11_r*
  local  '172.30.104.11' @ 172.30.104.11[500]
  remote '198.18.8.41' @ 198.18.8.41[500]
  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384
  established 21531s ago, rekeying in 4754s
  roswell-iso: #53, reqid 3, INSTALLED, TUNNEL, ESP:AES_GCM_16-256/ECP_384
    installed 1614s ago, rekeying in 1626s, expires in 2346s
    in  c207b113 (-|0x00000011),      0 bytes,     0 packets
    out cd9a6fb6 (-|0x00000011),      0 bytes,     0 packets
    local  0.0.0.0/0
    remote 0.0.0.0/0
  roswell-iso: #52, reqid 3, REKEYED, TUNNEL, ESP:AES_GCM_16-256/ECP_384
roswell-iso: #11, ESTABLISHED, IKEv2, b52f30fd63bee754_i* 7cce168322dd5f47_r
  local  '172.30.104.11' @ 172.30.104.11[500]
  remote '198.18.8.41' @ 198.18.8.41[500]
  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384
  established 21515s ago, rekeying in 5257s
`
	sas := ParseIKESAs(two)
	if len(sas) != 2 {
		t.Fatal(sas)
	}
	if a := sas[0]; a.Initiator || a.SPI != "43ac6df9f4d3e552" || a.Children != 1 {
		t.Errorf("#12: %+v", a)
	}
	if b := sas[1]; !b.Initiator || b.SPI != "b52f30fd63bee754" || b.Children != 0 {
		t.Errorf("#11: %+v", b)
	}
}
