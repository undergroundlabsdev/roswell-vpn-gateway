// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package render

import (
	"os"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/model"
)

func TestProposalsSplitGCMAndCBC(t *testing.T) {
	ike := &model.IKEProfile{Encryption: []string{"aes256gcm16", "aes256", "aes128gcm16"}, Integrity: []string{"sha384", "sha256"}, DH: []string{"ecp384", "modp2048"}}
	if got := ikeProposal(ike); got != "aes256gcm16-aes128gcm16-prfsha384-prfsha256-ecp384-modp2048,aes256-sha384-sha256-ecp384-modp2048" {
		t.Errorf("IKE = %s", got)
	}
	esp := &model.IPsecProfile{Protocol: "esp", Encryption: []string{"aes256gcm16", "aes128"}, Integrity: []string{"sha256"}, PFSDH: "ecp256", Lifetime: model.Duration(time.Hour)}
	if got := ipsecProposal(esp); got != "aes256gcm16-ecp256,aes128-sha256-ecp256" {
		t.Errorf("ESP = %s", got)
	}
	gcmOnly := &model.IPsecProfile{Protocol: "esp", Encryption: []string{"aes256gcm16"}, Integrity: []string{"sha256"}}
	if got := ipsecProposal(gcmOnly); got != "aes256gcm16" {
		t.Errorf("GCM ESP must not carry a hash: %s", got)
	}
}

func TestCertOptionsAndDNRender(t *testing.T) {
	m := model.New()
	m.IKEProfiles = []model.IKEProfile{{Name: "p", Version: 2, Encryption: []string{"aes256"}, Integrity: []string{"sha256"}, DH: []string{"ecp256"}, Lifetime: model.Duration(time.Hour)}}
	m.TunnelInterfaces = []model.TunnelInterface{{Name: "x", IfID: 7}}
	m.Gateways = []model.Gateway{{Name: "gw", LocalAddress: model.LocalAddress{IP: "203.0.113.10"}, PeerAddress: "198.51.100.7", IKEProfile: "p",
		Auth:  model.Auth{Local: model.AuthSide{Method: "certificate", Cert: "c"}, Peer: model.AuthSide{Method: "certificate", CA: "r"}},
		IDs:   model.IDs{Local: model.ID{Type: "dn"}, Peer: model.ID{Type: "dn", Value: "C=US, O=Peer, CN=peer"}},
		Certs: model.CertOptions{Send: model.SendAlways, RequestPeer: model.Bool(false)}}}
	m.Tunnels = []model.Tunnel{{Name: "t", Gateway: "gw", IPsecProfile: "p2-Roswell-Default", TunnelInterface: "x", Negotiation: model.NegInitiate}}
	m.AddBuiltins()
	f, err := VPN(m, "gw")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"send_cert = always", "send_certreq = no", `id = "C=US, O=Peer, CN=peer"`} {
		if !strings.Contains(f.Conf, want) {
			t.Errorf("missing %q:\n%s", want, f.Conf)
		}
	}
	// Local DN left empty: strongSwan uses the certificate's subject.
	local := f.Conf[strings.Index(f.Conf, "local {"):strings.Index(f.Conf, "remote {")]
	if strings.Contains(local, "id =") {
		t.Errorf("empty local DN rendered an id:\n%s", local)
	}
	// PSK only: certificate options are not written.
	m.Gateways[0].Auth = model.Auth{Local: model.AuthSide{Method: "psk"}, Peer: model.AuthSide{Method: "psk"}, PSK: "k"}
	m.Gateways[0].IDs = model.IDs{}
	f, _ = VPN(m, "gw")
	if strings.Contains(f.Conf, "send_cert") {
		t.Errorf("certificate options with PSK:\n%s", f.Conf)
	}
}

// The standards profiles (D34) render to exactly these proposals.
func TestStandardsProfiles(t *testing.T) {
	ike := map[string]string{
		"p1-Roswell-Default":   "aes256-sha256-ecp256-modp2048",
		"p1-Roswell-PQ-Hybrid": "aes256gcm16-prfsha384-ecp384-ecp521-ke1_mlkem768-ke1_none",
		"p1-NSA-CNSA1-GCM-256": "aes256gcm16-prfsha384-ecp384-modp3072",
		"p1-NSA-CNSA1-CBC-256": "aes256-sha384-ecp384-modp3072",
		"p1-NSA-CNSA2-GCM-256": "aes256gcm16-prfsha384-ecp384-ke1_mlkem1024",
		"p1-IETF-RFC8247":      "aes128gcm16-prfsha256-ecp256-modp2048,aes128-sha256-ecp256-modp2048",
		"p1-NIST-SP800-77r1":   "aes256gcm16-aes128gcm16-prfsha384-prfsha256-ecp384-ecp256",
		"p1-BSI-TR02102-3":     "aes256gcm16-aes128gcm16-prfsha384-prfsha256-ecp384bp-ecp256bp-ecp384-ecp256",
	}
	esp := map[string]string{
		"p2-Roswell-Default":   "aes256-sha256-ecp256",
		"p2-NSA-CNSA1-GCM-256": "aes256gcm16-ecp384",
		"p2-NSA-CNSA1-CBC-256": "aes256-sha384-ecp384",
		"p2-NSA-CNSA2-GCM-256": "aes256gcm16-ecp384-ke1_mlkem1024",
		"p2-IETF-RFC8221":      "aes128gcm16-ecp256,aes128-sha256-ecp256",
		"p2-NIST-SP800-77r1":   "aes256gcm16-aes128gcm16-ecp384",
		"p2-BSI-TR02102-3":     "aes256gcm16-aes128gcm16-ecp384bp",
	}
	m := model.New()
	for name, want := range ike {
		p := m.IKEProfile(name)
		if p == nil || !p.Builtin || p.Comment == "" {
			t.Fatalf("built-in %s missing or without its source", name)
		}
		if got := ikeProposal(p); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
	for name, want := range esp {
		p := m.IPsecProfile(name)
		if p == nil || !p.Builtin || p.Comment == "" {
			t.Fatalf("built-in %s missing or without its source", name)
		}
		if got := ipsecProposal(p); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
	var issues []model.Issue
	for i := range m.IKEProfiles {
		issues = append(issues, model.CheckIKEProfile(&m.IKEProfiles[i])...)
	}
	for i := range m.IPsecProfiles {
		issues = append(issues, model.CheckIPsecProfile(&m.IPsecProfiles[i])...)
	}
	for _, i := range issues {
		if i.Level == model.Error {
			t.Errorf("built-in profiles: %s", i)
		}
	}
	if len(m.IKEProfiles) != len(ike) || len(m.IPsecProfiles) != len(esp) {
		t.Errorf("%d IKE and %d IPSec built-ins, %d and %d checked here", len(m.IKEProfiles), len(m.IPsecProfiles), len(ike), len(esp))
	}
	// The retired Suite B profiles (D333) render as they did when they
	// were built in.
	retired := map[string]string{
		"p1-NSA-SuiteB-GCM-128": "aes128-sha256-ecp256",
		"p1-NSA-SuiteB-GCM-256": "aes256-sha384-ecp384",
		"p2-NSA-SuiteB-GCM-128": "aes128gcm16-ecp256",
		"p2-NSA-SuiteB-GCM-256": "aes256gcm16-ecp384",
	}
	for _, p := range model.RetiredIKEProfiles() {
		if got := ikeProposal(&p); got != retired[p.Name] {
			t.Errorf("retired %s = %s, want %s", p.Name, got, retired[p.Name])
		}
	}
	for _, p := range model.RetiredIPsecProfiles() {
		if got := ipsecProposal(&p); got != retired[p.Name] {
			t.Errorf("retired %s = %s, want %s", p.Name, got, retired[p.Name])
		}
	}
}

// D333: the post-quantum key exchange of an IPSec profile follows the PFS
// group in every ESP proposal, written as in the IKE proposal: ke1_ per
// method, and ke1_none unless it is required.
func TestESPPostQuantum(t *testing.T) {
	p := &model.IPsecProfile{Protocol: "esp", Encryption: []string{"aes256gcm16", "aes256"}, Integrity: []string{"sha384"}, PFSDH: "ecp384",
		AdditionalKE: []string{"mlkem1024", "mlkem768"}}
	if got := ipsecProposal(p); got != "aes256gcm16-ecp384-ke1_mlkem1024-ke1_mlkem768-ke1_none,aes256-sha384-ecp384-ke1_mlkem1024-ke1_mlkem768-ke1_none" {
		t.Errorf("optional: %s", got)
	}
	p.PQRequired = true
	if got := ipsecProposal(p); got != "aes256gcm16-ecp384-ke1_mlkem1024-ke1_mlkem768,aes256-sha384-ecp384-ke1_mlkem1024-ke1_mlkem768" {
		t.Errorf("required: %s", got)
	}
	// The same choice in an IKE profile is written the same way.
	ike := &model.IKEProfile{Encryption: []string{"aes256"}, Integrity: []string{"sha384"}, DH: []string{"ecp384"}, AdditionalKE: p.AdditionalKE, PQRequired: true}
	if got := ikeProposal(ike); got != "aes256-sha384-ecp384-ke1_mlkem1024-ke1_mlkem768" {
		t.Errorf("IKE: %s", got)
	}
	// Without a PFS group there is no key exchange to follow (validation
	// refuses such a profile).
	p.PFSDH = ""
	if got := ipsecProposal(p); got != "aes256gcm16,aes256-sha384" {
		t.Errorf("no PFS: %s", got)
	}
	// In the file: the CNSA 2.0 tunnel's rekeys.
	m := model.New()
	m.TunnelInterfaces = []model.TunnelInterface{{Name: "x", IfID: 7}}
	m.Gateways = []model.Gateway{{Name: "gw", LocalAddress: model.LocalAddress{IP: "203.0.113.10"}, PeerAddress: "198.51.100.7", IKEProfile: "p1-NSA-CNSA2-GCM-256",
		Auth: model.Auth{Local: model.AuthSide{Method: "psk"}, Peer: model.AuthSide{Method: "psk"}, PSK: "k"}}}
	m.Tunnels = []model.Tunnel{{Name: "t", Gateway: "gw", IPsecProfile: "p2-NSA-CNSA2-GCM-256", TunnelInterface: "x", Negotiation: model.NegInitiate}}
	f, err := VPN(m, "gw")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024\n", "esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024\n"} {
		if !strings.Contains(f.Conf, want) {
			t.Errorf("missing %q:\n%s", want, f.Conf)
		}
	}
}

// D45: a lifesize left in a model file is never rendered.
func TestNoRekeyBytes(t *testing.T) {
	data, err := os.ReadFile(confDir + "/psk-ikev2-multi.model.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	for i := range m.IPsecProfiles {
		m.IPsecProfiles[i].LifeBytes, m.IPsecProfiles[i].LifePackets = 4000000000, 1000
	}
	files, errs := renderAll(m)
	if len(errs) > 0 || len(files) == 0 {
		t.Fatalf("render: %v", errs)
	}
	for _, f := range files {
		if strings.Contains(f.Conf, "rekey_bytes") || strings.Contains(f.Conf, "rekey_packets") {
			t.Errorf("%s renders a lifesize:\n%s", f.VPN, f.Conf)
		}
	}
}

// No value can add a section or a setting to the file (D293): validation
// refuses such an identity first, and the writer refuses it as well.
func TestAValueCannotBreakOutOfItsLine(t *testing.T) {
	inject := "peer.example\n    }\n}\nconnections {\n    evil {\n        remote_addrs = %any"
	for _, id := range []model.ID{{Type: "fqdn", Value: inject}, {Type: "dn", Value: `CN=a" }`}, {Value: "a } b"}, {Value: "a # b"}} {
		m := model.New()
		m.IKEProfiles = []model.IKEProfile{{Name: "p", Version: 2, Encryption: []string{"aes256"}, Integrity: []string{"sha256"}, DH: []string{"ecp256"}, Lifetime: model.Duration(time.Hour)}}
		m.TunnelInterfaces = []model.TunnelInterface{{Name: "x", IfID: 7}}
		m.Gateways = []model.Gateway{{Name: "gw", LocalAddress: model.LocalAddress{IP: "203.0.113.10"}, PeerAddress: "198.51.100.7", IKEProfile: "p",
			Auth: model.Auth{Local: model.AuthSide{Method: "psk"}, Peer: model.AuthSide{Method: "psk"}, PSK: "k"},
			IDs:  model.IDs{Peer: id}}}
		m.Tunnels = []model.Tunnel{{Name: "t", Gateway: "gw", IPsecProfile: "p2-Roswell-Default", TunnelInterface: "x", Negotiation: model.NegInitiate}}
		m.AddBuiltins()
		if f, err := VPN(m, "gw"); err == nil {
			t.Errorf("%q was written:\n%s%s", id.Value, f.Conf, f.Secrets)
		}
	}
}

// A key for each direction (D301): this gateway's key is owned by both IDs,
// so charon sends it; the peer's by the peer's ID alone, so it is tried for
// that peer only.
func TestAKeyForEachDirection(t *testing.T) {
	m := model.New()
	m.IKEProfiles = []model.IKEProfile{{Name: "p", Version: 2, Encryption: []string{"aes256"}, Integrity: []string{"sha256"}, DH: []string{"ecp256"}, Lifetime: model.Duration(time.Hour)}}
	m.TunnelInterfaces = []model.TunnelInterface{{Name: "x", IfID: 7}}
	m.Gateways = []model.Gateway{{Name: "gw", LocalAddress: model.LocalAddress{IP: "203.0.113.10"}, PeerAddress: "198.51.100.7", IKEProfile: "p",
		Auth: model.Auth{Local: model.AuthSide{Method: "psk"}, Peer: model.AuthSide{Method: "psk"}, PSK: "the-key-we-send", PeerPSK: "the key\" they send"},
		IDs:  model.IDs{Peer: model.ID{Type: "fqdn", Value: "peer.example.net"}}}}
	m.Tunnels = []model.Tunnel{{Name: "t", Gateway: "gw", IPsecProfile: "p2-Roswell-Default", TunnelInterface: "x", Negotiation: model.NegInitiate}}
	m.AddBuiltins()
	f, err := VPN(m, "gw")
	if err != nil {
		t.Fatal(err)
	}
	want := "secrets {\n    ike-gw {\n        id-local = 203.0.113.10\n        id-peer = peer.example.net\n        secret = \"the-key-we-send\"\n    }\n" +
		"    ikepeer-gw {\n        id-peer = peer.example.net\n        secret = 0sdGhlIGtleSIgdGhleSBzZW5k\n    }\n}\n"
	if !strings.Contains(f.Secrets, want) {
		t.Fatalf("secrets:\n%s\nwant:\n%s", f.Secrets, want)
	}
	// One key: one section, as before.
	m.Gateways[0].Auth.PeerPSK = ""
	if f, _ := VPN(m, "gw"); strings.Contains(f.Secrets, "ikepeer") {
		t.Fatalf("%s", f.Secrets)
	}
}
