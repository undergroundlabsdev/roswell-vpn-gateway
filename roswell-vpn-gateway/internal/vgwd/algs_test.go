// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

// A commit names what the installed strongSwan cannot negotiate (D269):
// the IKE profile's algorithms, and the IPSec profile's key exchanges of a
// rekey, its post-quantum one included (D333).
func TestAlgorithmProblems(t *testing.T) {
	const text = `
schema_version: 1
interfaces:
  - {label: OUT-0001, addresses: [192.0.2.1/24]}
virtual_routers: [{name: VR-01}]
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01}
ipsec_profiles:
  - {name: p2-pq, protocol: esp, encryption: [aes256gcm16], pfs_dh: ecp384, additional_ke: [mlkem768], lifetime: 1h, anti_replay: {enabled: true, window: 128}}
vpn_connections:
  - name: site-b
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.3
    auth: {local: {method: psk}, peer: {method: psk}, psk: correct-horse-battery}
    ike_profile: p1-NSA-CNSA1-GCM-256
    ipsec_profile: IPSEC
    tunnel_interface: TUN-0001
`
	// Debian 13's strongSwan 6.0.1: everything of the catalog but ML-KEM.
	noMLKEM := map[string]bool{}
	for _, tr := range []string{"AES_GCM_16", "AES_CBC", "HMAC_SHA2_256_128", "HMAC_SHA2_384_192", "PRF_HMAC_SHA2_256", "PRF_HMAC_SHA2_384",
		"MODP_2048", "MODP_3072", "ECP_256", "ECP_384"} {
		noMLKEM[tr] = true
	}
	withMLKEM := map[string]bool{"ML_KEM_768": true, "ML_KEM_1024": true}
	for k := range noMLKEM {
		withMLKEM[k] = true
	}
	for _, tc := range []struct {
		ipsec string
		have  map[string]bool
		want  string // "" for no problem
	}{
		{"p2-NSA-CNSA1-GCM-256", noMLKEM, ""},
		{"p2-NSA-CNSA2-GCM-256", noMLKEM, "use ml-kem-1024, which"},
		{"p2-NSA-CNSA2-GCM-256", withMLKEM, ""},
		{"p2-pq", noMLKEM, "use ml-kem-768, which"},
		{"p2-pq", withMLKEM, ""},
	} {
		c, err := config.Parse([]byte(strings.Replace(text, "IPSEC", tc.ipsec, 1)))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(algorithmProblems(c, tc.have), "\n")
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s with ML-KEM %v: %q, want %q", tc.ipsec, tc.have["ML_KEM_1024"], got, tc.want)
		}
		if tc.want != "" && !strings.HasPrefix(got, "VPN Connection site-b: its crypto profiles") {
			t.Errorf("%s: %q", tc.ipsec, got)
		}
	}
}
