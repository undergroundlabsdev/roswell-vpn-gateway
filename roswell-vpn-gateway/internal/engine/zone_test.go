// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

// A configuration kept since before D359 is applied at the start without
// being checked again: an address with a zone, which may hold line breaks,
// reaches neither the packet filter nor the management settings.
func TestAnAddressWithAZoneIsNotApplied(t *testing.T) {
	const evil = `"fe80::1%x\ninjected"`
	e, f, _, _, st := setup(t)
	c, err := config.Parse([]byte(strings.NewReplacer("addresses: [192.0.2.1/24]", `addresses: ["2001:db8::1/64"]`,
		"gateways: [192.0.2.254]", "gateways: []", "local_address: 192.0.2.1", `local_address: "2001:db8::1"`,
		"peer_address: 192.0.2.3", "peer_address: "+evil).Replace(cfgText)))
	if err != nil {
		t.Fatal(err)
	}
	const raw = "fe80::1%x\ninjected"
	c.System = &config.System{Gateways: []string{raw}, DNSServers: []string{raw}, StaticRoutes: []config.SystemRoute{{Destination: "fd00:9::/64", Gateway: raw}}}
	// What else this configuration lacks is not the point here.
	_, _ = e.Apply(context.Background(), c, st)
	if strings.Contains(f.FilterText, "injected") {
		t.Errorf("the packet filter:\n%s", f.FilterText)
	}
	if n := len(f.Mgmt.Gateways) + len(f.Mgmt.DNS) + len(f.Mgmt.Routes); n != 0 {
		t.Errorf("management settings: %+v", f.Mgmt)
	}
	if f.FilterText == "" {
		t.Error("nothing was applied: the test shows nothing")
	}
}
