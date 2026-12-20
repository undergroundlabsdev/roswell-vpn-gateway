// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"strings"
	"testing"
)

// vgw restart ike (D340): the daemon is restarted, then the running
// configuration is applied again, which loads its VPN Connections; an
// Outside interface without a daemon, or not an Outside interface, is
// refused and nothing is restarted.
func TestRestartIKE(t *testing.T) {
	e, f, _, c, st := setup(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	for _, name := range [][]string{nil, {"OUT-0001"}} {
		f.Log = nil
		report, err := e.RestartIKE(ctx, c, st, name)
		if err != nil {
			t.Fatal(err)
		}
		restarted, loaded := at(f.Log, "restart ike VR-OUT-0001"), at(f.Log, "load ike VR-OUT-0001")
		if restarted < 0 || loaded < restarted {
			t.Fatalf("%v: %v", name, f.Log)
		}
		if len(report) == 0 || report[0] != "IKE daemon for OUT-0001 restarted on request" {
			t.Fatalf("%v", report)
		}
	}
	for _, bad := range []string{"OUT-0002", "IN-0001", "VR-OUT-0001", "OUT-1"} {
		f.Log = nil
		if _, err := e.RestartIKE(ctx, c, st, []string{bad}); err == nil {
			t.Fatalf("%s accepted", bad)
		}
		if strings.Contains(strings.Join(f.Log, "\n"), "restart ike") {
			t.Fatalf("%s: %v", bad, f.Log)
		}
	}
	// No VPN Connection: no daemon to restart.
	c.VPNConnections = nil
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if _, err := e.RestartIKE(ctx, c, st, nil); err == nil || !strings.Contains(err.Error(), "no IKE daemon runs") {
		t.Fatalf("%v", err)
	}
}
