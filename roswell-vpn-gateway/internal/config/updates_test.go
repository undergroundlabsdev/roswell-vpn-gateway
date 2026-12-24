// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

const updatesText = `
updates:
  enabled: true
  schedule: weekly
  weekday: sunday
  time: "03:30"
  install: all
  restart: when-necessary
`

// The schedule of the updates (D374) is one setting of the cluster, in the
// shared part of the file: what is checked, what each empty key means, and
// that it stays as it is through a round trip.
func TestUpdateSchedule(t *testing.T) {
	c, err := Parse([]byte(updatesText))
	if err != nil {
		t.Fatal(err)
	}
	if ps := said(c); ps != "" {
		t.Fatalf("%s", ps)
	}
	u := c.Updates
	if !u.On() || u.InstallOf() != UpdateAll || !u.RestartWhenNecessary() || u.Weekday != "sunday" {
		t.Fatalf("%+v", u)
	}
	// The shared part of the file: the same for every gateway, kept as it
	// was written.
	text, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(text), "\nupdates:\n  enabled: true\n  schedule: weekly\n  weekday: sunday\n  time: \"03:30\"\n  install: all\n  restart: when-necessary\n") {
		t.Fatalf("the file:\n%s", text)
	}
	// In a file of a cluster, it is in the common part, not in a section.
	v2 := "schema_version: 2\n" + updatesText + "gateways:\n  - {uuid: cf61d42d-5d44-4c47-9bd8-63845817669d, name: gw1}\n  - {uuid: 0b8e3f9e-4f0c-4d36-9d6e-1d2b7f0c9a11, name: gw2}\n"
	for _, uuid := range []string{"cf61d42d-5d44-4c47-9bd8-63845817669d", "0b8e3f9e-4f0c-4d36-9d6e-1d2b7f0c9a11"} {
		v, err := ParseFor([]byte(v2), uuid, "")
		if err != nil || !v.Updates.On() || v.Updates.Time != "03:30" {
			t.Fatalf("view of %s: %v %+v", uuid, err, v.Updates)
		}
	}
	back, err := Parse(text)
	if err != nil || *back.Updates != *c.Updates {
		t.Fatalf("round trip: %v %+v", err, back.Updates)
	}

	// The defaults: security updates only, no restart, and no key for them.
	d, err := Parse([]byte("updates:\n  enabled: true\n  schedule: daily\n  time: \"04:00\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ps := said(d); ps != "" {
		t.Fatalf("defaults: %s", ps)
	}
	if d.Updates.InstallOf() != UpdateSecurity || d.Updates.RestartWhenNecessary() {
		t.Fatalf("defaults: %+v", d.Updates)
	}
	if text, _ := d.Marshal(); strings.Contains(string(text), "install:") || strings.Contains(string(text), "restart:") {
		t.Fatalf("a default became a value:\n%s", text)
	}
	// The words of the defaults are taken too, and kept as written.
	if e, _ := Parse([]byte("updates:\n  schedule: daily\n  time: \"04:00\"\n  install: security\n  restart: \"no\"\n")); said(e) != "" || e.Updates.InstallOf() != UpdateSecurity || e.Updates.RestartWhenNecessary() {
		t.Fatalf("the words of the defaults: %s %+v", said(e), e.Updates)
	}
	// No schedule: nothing to check, and off.
	var none *UpdateSchedule
	if none.On() || none.InstallOf() != UpdateSecurity {
		t.Fatal("no schedule")
	}

	for change, want := range map[string]string{
		"schedule: weekly":        "schedule: monthly",
		"weekday: sunday":         "weekday: someday",
		"time: \"03:30\"":         "time: \"24:00\"",
		"install: all":            "install: everything",
		"restart: when-necessary": "restart: always",
		"  weekday: sunday\n":     "",
		"  time: \"03:30\"\n":     "",
		"  schedule: weekly\n":    "",
	} {
		c, err := Parse([]byte(strings.Replace(updatesText, change, want, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if ps := said(c); !strings.Contains(ps, "Updates:") {
			t.Errorf("%q -> %q: not refused (%q)", change, want, ps)
		}
	}
	// Off, the rest is still checked: it takes effect when an admin
	// switches it on.
	off, _ := Parse([]byte(strings.Replace(updatesText, "enabled: true", "enabled: false", 1)))
	if ps := said(off); ps != "" || off.Updates.On() {
		t.Fatalf("off: %q", ps)
	}
	bad, _ := Parse([]byte(strings.Replace(strings.Replace(updatesText, "enabled: true", "enabled: false", 1), "install: all", "install: some", 1)))
	if ps := said(bad); !strings.Contains(ps, "Updates:") {
		t.Fatalf("off with a wrong value: %q", ps)
	}
}
