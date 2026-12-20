// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/pki"
)

func testCA(t *testing.T, kt pki.KeyType) []byte {
	t.Helper()
	ca, _, err := pki.NewRootCA(pki.CAOptions{Subject: pki.Subject{CN: string(kt)}, KeyType: kt, Validity: time.Hour, PathLen: 0}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return pki.CertPEM(ca)
}

// A daemon that is given an ML-DSA certificate takes IKE messages of up to
// 65535 bytes (D345, D346): it is restarted once for it, when the limit
// comes, and not when it goes. One with ECDSA certificates alone has the
// settings of before, to the letter.
func TestMLDSARaisesTheMessageLimit(t *testing.T) {
	l, _ := root(t)
	ctx := context.Background()
	out := Instance{Kind: Outside, Number: 1}
	ports := []string{"enX1", "enX1.300"}
	settings := filepath.Join(l.ikeDir(out), "strongswan.conf")
	ec := map[string][]byte{CredCA + "/ec-ca.pem": testCA(t, pki.ECDSAP384)}
	pq := map[string][]byte{CredCA + "/ec-ca.pem": ec[CredCA+"/ec-ca.pem"], CredCA + "/pq-ca.pem": testCA(t, pki.MLDSA87)}

	if restart, err := l.WriteIKE(ctx, out, ports, "", ec); err != nil || restart {
		t.Fatalf("first: %v %v", restart, err)
	}
	text, _ := os.ReadFile(settings)
	want := ikeSettingsText(ports, ikeUser(out), filepath.Join(l.ikeRun(out), "charon.vici"))
	if string(text) != want || strings.Contains(string(text), "max_packet") {
		t.Fatalf("ECDSA alone changed the settings:\n%s", text)
	}
	if restart, err := l.WriteIKE(ctx, out, ports, "", pq); err != nil || !restart {
		t.Fatalf("the limit came without a restart: %v %v", restart, err)
	}
	text, _ = os.ReadFile(settings)
	if !strings.Contains(string(text), "charon-systemd {\n") || !strings.Contains(string(text), "\n  max_packet = 65535\n  plugins {\n") {
		t.Fatalf("settings:\n%s", text)
	}
	if strings.Count(string(text), "max_packet") != 1 || strings.Index(string(text), "max_packet") > strings.Index(string(text), "swanctl {") {
		t.Fatalf("max_packet not in the daemon's own section:\n%s", text)
	}
	if restart, err := l.WriteIKE(ctx, out, ports, "", pq); err != nil || restart {
		t.Fatalf("written again: %v %v", restart, err)
	}
	// An ML-DSA certificate of this gateway, with no ML-DSA CA: the same.
	ca, caKey, _ := pki.NewRootCA(pki.CAOptions{Subject: pki.Subject{CN: "pq"}, KeyType: pki.MLDSA87, Validity: time.Hour}, time.Now())
	leaf, _, err := pki.Issue(ca, caKey, pki.IssueOptions{Subject: pki.Subject{CN: "gw"}, Validity: time.Hour}, ca.SerialNumber, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !largeMessages(map[string][]byte{CredCert + "/gw.pem": append([]byte("# managed\n"), pki.CertPEM(leaf)...)}) {
		t.Error("an ML-DSA certificate of the gateway's own is not seen")
	}
	if largeMessages(map[string][]byte{CredKey + "/gw.pem": pki.CertPEM(leaf), CredCRL + "/x.crl": []byte("junk")}) {
		t.Error("keys and CRLs are not looked at")
	}
	// The limit goes: written, no restart; the daemon keeps it until it
	// starts again.
	if restart, err := l.WriteIKE(ctx, out, ports, "", ec); err != nil || restart {
		t.Fatalf("the limit went with a restart: %v %v", restart, err)
	}
	if text, _ = os.ReadFile(settings); string(text) != want {
		t.Fatalf("settings:\n%s", text)
	}
	// A daemon that runs with 1.10.0's first limit, 30000 (a lab
	// gateway's), is restarted for the new one; without ML-DSA it keeps
	// it until it starts again (D346).
	before := strings.Replace(want, "  plugins {\n", "  max_packet = 30000\n  plugins {\n", 1)
	if err := os.WriteFile(settings, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	if restart, err := l.WriteIKE(ctx, out, ports, "", ec); err != nil || restart {
		t.Fatalf("30000 without ML-DSA: %v %v", restart, err)
	}
	if err := os.WriteFile(settings, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	if restart, err := l.WriteIKE(ctx, out, ports, "", pq); err != nil || !restart {
		t.Fatalf("30000 to 65535: %v %v", restart, err)
	}
	if restart, err := l.WriteIKE(ctx, out, ports, "", pq); err != nil || restart {
		t.Fatalf("65535 again: %v %v", restart, err)
	}
	// Another port still restarts, with or without it.
	if restart, err := l.WriteIKE(ctx, out, []string{"enX1"}, "", pq); err != nil || !restart {
		t.Fatalf("a port and the limit: %v %v", restart, err)
	}
	if restart, err := l.WriteIKE(ctx, out, ports, "", pq); err != nil || !restart {
		t.Fatalf("a port: %v %v", restart, err)
	}
}
