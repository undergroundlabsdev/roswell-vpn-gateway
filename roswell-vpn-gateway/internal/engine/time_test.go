// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"slices"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

// Every apply gives chrony the gateway's time servers (D372), also when
// the gateway has no management settings: none set is the ntp.org pool.
func TestApplyGivesTheTimeServers(t *testing.T) {
	e, f, _, c, st := setup(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if !f.TimeSet || len(f.Time.Servers) != 0 || f.Time.Off {
		t.Fatalf("no setting: %v %+v", f.TimeSet, f.Time)
	}
	c.System = &config.System{TimeServers: []string{"ntp1.example.com", "192.0.2.123"}}
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Time.Servers, []string{"ntp1.example.com", "192.0.2.123"}) || f.Time.Off {
		t.Fatalf("servers: %+v", f.Time)
	}
	c.System = &config.System{NoTimeServers: true}
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if !f.Time.Off || len(f.Time.Servers) != 0 {
		t.Fatalf("off: %+v", f.Time)
	}
}

// A value that validation would refuse never reaches chrony: the running
// configuration is applied at a start without being checked again.
func TestApplyGivesOnlyValidTimeServers(t *testing.T) {
	e, f, _, c, st := setup(t)
	c.System = &config.System{TimeServers: []string{"ntp.example.com\nserver evil.example", "192.0.2.123"}}
	if _, err := e.Apply(context.Background(), c, st); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Time.Servers, []string{"192.0.2.123"}) {
		t.Fatalf("%q", f.Time.Servers)
	}
}

// chrony's file cannot be written: the apply says so and goes on, since
// the tunnels do not depend on the clock of this moment.
func TestATimeFailureDoesNotStopTheApply(t *testing.T) {
	e, f, _, c, st := setup(t)
	f.FailOn = "time"
	report, err := e.Apply(context.Background(), c, st)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(report, "\n"), "the time servers could not be given to chrony") {
		t.Fatalf("report:\n%s", strings.Join(report, "\n"))
	}
	if f.FilterText == "" {
		t.Fatal("the apply stopped")
	}
}
