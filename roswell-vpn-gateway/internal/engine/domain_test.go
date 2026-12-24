// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

// The apply gives the platform the gateway's domain (D376), or that it has
// none. A value that validation would refuse never reaches /etc/hosts:
// the running configuration is applied at a start without a new check.
func TestApplyGivesTheDomain(t *testing.T) {
	e, f, _, c, st := setup(t)
	ctx := context.Background()
	c.System = &config.System{Domain: "example.net"}
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if f.Mgmt.Domain != "example.net" || f.Mgmt.NoDomain {
		t.Fatalf("domain: %+v", f.Mgmt)
	}
	c.System = &config.System{NoDomain: true}
	if _, err := e.Apply(ctx, c, st); err != nil {
		t.Fatal(err)
	}
	if f.Mgmt.Domain != "" || !f.Mgmt.NoDomain {
		t.Fatalf("no domain: %+v", f.Mgmt)
	}
	for _, bad := range []string{"example.net\n127.0.0.1 evil.example", "Example.net", "a..b"} {
		f.Mgmt.Domain, f.Mgmt.NoDomain = "x", true
		c.System = &config.System{Domain: bad, DNSServers: []string{"172.31.10.31"}}
		if _, err := e.Apply(ctx, c, st); err != nil {
			t.Fatal(err)
		}
		if f.Mgmt.Domain != "" || f.Mgmt.NoDomain {
			t.Errorf("%q reached the platform: %+v", bad, f.Mgmt)
		}
	}
}
