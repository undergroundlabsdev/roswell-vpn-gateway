// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

// An apply sets the gateway's time zone when the configuration names one
// (D389). None named: the system's zone, which the setup wizard set, stays.
func TestApplySetsTheTimeZone(t *testing.T) {
	e, f, _, c, st := setup(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if f.TimeZone != "" {
		t.Fatalf("a time zone was set with none in the configuration: %q", f.TimeZone)
	}
	c.System = &config.System{TimeZone: "Europe/Berlin"}
	report, err := e.Apply(ctx, c, st)
	if err != nil {
		t.Fatal(err)
	}
	if f.TimeZone != "Europe/Berlin" || !strings.Contains(strings.Join(report, "\n"), "time zone: Europe/Berlin") {
		t.Fatalf("the zone is %q, the report:\n%s", f.TimeZone, strings.Join(report, "\n"))
	}
	// The same again is not said again.
	if report, _ = e.Apply(ctx, c, st); strings.Contains(strings.Join(report, "\n"), "time zone") {
		t.Errorf("an apply that changed nothing speaks of the time zone:\n%s", strings.Join(report, "\n"))
	}
	// A name that validation would refuse never reaches the system: the
	// running configuration is applied at a start without a check.
	c.System = &config.System{TimeZone: "../../etc/shadow"}
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if f.TimeZone != "Europe/Berlin" {
		t.Errorf("a bad name was given to the system: %q", f.TimeZone)
	}
}

// The zone cannot be set: the apply says so and goes on.
func TestATimeZoneFailureDoesNotStopTheApply(t *testing.T) {
	e, f, _, c, st := setup(t)
	c.System = &config.System{TimeZone: "Europe/Berlin"}
	f.FailOn = "time zone"
	report, err := e.Apply(context.Background(), c, st)
	if err != nil {
		t.Fatalf("the apply stopped: %v", err)
	}
	if !strings.Contains(strings.Join(report, "\n"), "the time zone could not be set") {
		t.Errorf("the report does not say it:\n%s", strings.Join(report, "\n"))
	}
}
