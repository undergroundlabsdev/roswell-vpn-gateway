// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"os"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// "vgw show running" and the rest show every pre-shared key and password
// as the placeholder (D355); what they show, loaded again, is the same
// configuration, the placeholders taking the values the gateway has.
func TestShowMasksSecrets(t *testing.T) {
	text, err := os.ReadFile("../../internal/engine/testdata/releases/1.11.0/shared.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const gw, name = "cf61d42d-5d44-4c47-9bd8-63845817669d", "roswell-gw1"
	run, err := config.ParseFor(text, gw, name)
	if err != nil {
		t.Fatal(err)
	}
	full, err := run.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(full), "fixture-secret-") {
		t.Fatal("the fixture has no secret to hide")
	}
	shown, err := maskedText(&control.Response{Text: string(full), Gateway: gw, GatewayName: name})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(shown, "fixture-secret-") || strings.Contains(shown, "not-a-real-one") {
		t.Fatalf("a secret is shown:\n%s", shown)
	}
	if !strings.Contains(shown, "psk: '"+config.Redacted+"'") && !strings.Contains(shown, "psk: \""+config.Redacted+"\"") {
		t.Fatalf("no placeholder for the pre-shared keys:\n%s", shown)
	}
	// Loaded again (vgwd's load does this): the same as before.
	back, err := config.ParseFor([]byte(shown), gw, name)
	if err != nil {
		t.Fatal(err)
	}
	if missing := back.RestoreSecrets(run, run); len(missing) != 0 {
		t.Fatalf("not restored: %v", missing)
	}
	again, err := back.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(full) {
		t.Fatalf("the round trip changed the configuration:\n%s\n----\n%s", again, full)
	}
	// Text this release cannot read is not shown by the masking.
	if _, err := maskedText(&control.Response{Text: "vpn_connections: [", Gateway: gw, GatewayName: name}); err == nil || !strings.Contains(err.Error(), "--secrets") {
		t.Fatalf("%v", err)
	}
}

// --secrets is taken by the commands that show a configuration, and by no
// other.
func TestShowSecretsArguments(t *testing.T) {
	for _, args := range [][]string{
		{"show", "running", "--secret"}, {"show", "status", "--secrets"}, {"show", "running", "--secrets", "x"},
		{"show", "revisions", "--secrets"},
		{"show"}, // 1.11.1 panicked here (D358)
	} {
		if rc := run(args); rc != 2 {
			t.Errorf("%q: exit %d, want 2", args, rc)
		}
	}
}
