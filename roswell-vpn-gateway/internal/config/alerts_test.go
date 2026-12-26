// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"slices"
	"strings"
	"testing"
)

const alertsText = `
alerts:
  enabled: true
  email:
    server: mail.lab.test
    user: roswell
    password: the-password-of-the-mail-account
    from: gateway@lab.test
    to: [noc@lab.test, Ops.Team@lab.test]
  webhook:
    url: https://hooks.lab.test:8443/roswell?team=noc
    secret: a-webhook-secret-of-24-chars
  events_off: [updates]
`

// Alerts (D375): the settings, their defaults, every refusal, and the two
// secrets kept out of every view.
func TestAlerts(t *testing.T) {
	c, err := Parse([]byte(alertsText))
	if err != nil {
		t.Fatal(err)
	}
	if ps := said(c); ps != "" {
		t.Fatalf("%s", ps)
	}
	a := c.Alerts
	if !a.On() || a.Email.SecurityOf() != AlertSTARTTLS || a.Email.PortOf() != 587 {
		t.Errorf("defaults: %+v", a.Email)
	}
	if a.Sends(AlertUpdates) || !a.Sends(AlertVPN) || !a.Sends(AlertUpdateFailed) {
		t.Errorf("events: %v", a.Off)
	}
	if (&AlertEmail{Security: AlertTLS}).PortOf() != 465 || (&AlertEmail{Security: AlertNoTLS}).PortOf() != 25 {
		t.Error("the ports of tls and none")
	}
	var off *Alerts
	if off.On() || off.Sends(AlertVPN) || (&Alerts{Enabled: true}).On() {
		t.Error("alerts without a way to send are on")
	}
	// A round trip keeps each value and adds none.
	out, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"alerts:", "server: mail.lab.test", "events_off:", "- updates", "url: https://hooks.lab.test:8443/roswell?team=noc"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("written without %q:\n%s", want, out)
		}
	}
	for _, not := range []string{"port:", "security:", "all_updates"} {
		if strings.Contains(string(out), not) {
			t.Errorf("a default is written as a value (%q):\n%s", not, out)
		}
	}
	// The secrets: the placeholder in a view, the stored value when it comes back.
	red := c.Redact()
	if red.Alerts.Email.Password != Redacted || red.Alerts.Webhook.Secret != Redacted || c.Alerts.Email.Password == Redacted {
		t.Fatalf("redacted %+v %+v", red.Alerts.Email, red.Alerts.Webhook)
	}
	if red.SecretTyped() || !c.SecretTyped() {
		t.Error("SecretTyped does not see the secrets of the alerts")
	}
	if missing := red.restoreFlat(c); len(missing) != 0 || red.Alerts.Email.Password != "the-password-of-the-mail-account" || red.Alerts.Webhook.Secret != "a-webhook-secret-of-24-chars" {
		t.Errorf("restored %+v %+v, missing %v", red.Alerts.Email, red.Alerts.Webhook, missing)
	}
	// A secret is never sent to a place other than the place it was typed for.
	moved := c.Redact()
	moved.Alerts.Email.Server = "mail.attacker.test"
	moved.Alerts.Webhook.URL = "https://hooks.attacker.test/roswell"
	missing := moved.restoreFlat(c)
	if moved.Alerts.Email.Password != "" || moved.Alerts.Webhook.Secret != "" || len(missing) != 2 {
		t.Errorf("a secret went to another place: %+v %+v %v", moved.Alerts.Email, moved.Alerts.Webhook, missing)
	}
	if !strings.Contains(strings.Join(missing, "\n"), "Alerts: type the password of the mail account. The gateway does not have it") {
		t.Errorf("missing: %v", missing)
	}
	// The same server met another way (D293's rule, D386): another
	// security or another trusted CA gets no stored secret either.
	for name, change := range map[string]func(c *Config){
		"security":   func(c *Config) { c.Alerts.Email.Security = AlertTLS; c.Alerts.Email.Port = 587 },
		"trusted CA": func(c *Config) { c.Alerts.Email.TrustedCA = "other-ca"; c.Alerts.Webhook.TrustedCA = "other-ca" },
	} {
		m := c.Redact()
		change(m)
		missing := m.restoreFlat(c)
		if m.Alerts.Email.Password != "" || (name == "trusted CA" && m.Alerts.Webhook.Secret != "") {
			t.Errorf("%s: a secret went to a server met another way: %+v %+v %v", name, m.Alerts.Email, m.Alerts.Webhook, missing)
		}
	}
	// The same values, also with the defaults written out: the secrets stay.
	same := c.Redact()
	same.Alerts.Email.Security, same.Alerts.Email.Port = AlertSTARTTLS, 587
	if missing := same.restoreFlat(c); len(missing) != 0 {
		t.Errorf("the same destination lost its secrets: %v", missing)
	}

	for change, want := range map[string]string{
		"  enabled: true\n  email:":                             "ALL",
		"server: mail.lab.test":                                 "server: \"mail lab\"",
		"from: gateway@lab.test":                                "from: \"Gateway <gateway@lab.test>\"",
		"to: [noc@lab.test, Ops.Team@lab.test]":                 "to: [a@lab.test, b@lab.test, c@lab.test, d@lab.test, e@lab.test, f@lab.test]",
		"to: [noc@lab.test, Ops.Team@lab.test]\n":               "to: [noc@lab.test, NOC@lab.test]\n",
		"to: [noc@lab.test, Ops.Team@lab.test]\n ":              "to: []\n ",
		"    user: roswell\n":                                   "    security: none\n    user: roswell\n",
		"    user: roswell\n ":                                  "    security: ssl\n    user: roswell\n ",
		"url: https://hooks.lab.test:8443/roswell?team=noc":     "url: http://hooks.lab.test/roswell",
		"url: https://hooks.lab.test:8443/roswell?team=noc\n":   "url: https://user:pw@hooks.lab.test/roswell\n",
		"secret: a-webhook-secret-of-24-chars":                  "secret: short",
		"events_off: [updates]":                                 "events_off: [updates, coffee]",
		"events_off: [updates]\n":                               "events_off: [updates, updates]\n",
		"    password: the-password-of-the-mail-account\n":      "    password: \"two\\nlines\"\n",
		"    user: roswell\n    password: the-password-of-the-": "    password: the-",
	} {
		text := strings.Replace(alertsText, change, want, 1)
		if want == "ALL" {
			text = "alerts:\n  enabled: true\n"
		}
		if text == alertsText {
			t.Fatalf("%q is not in the text", change)
		}
		c, err := Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if ps := said(c); !strings.Contains(ps, "Alerts") {
			t.Errorf("%q: accepted (%q)", want, ps)
		}
	}
	// Disabled with nothing set: nothing to say.
	c, _ = Parse([]byte("alerts:\n  events_off: [vpn]\n"))
	if ps := said(c); ps != "" {
		t.Error(ps)
	}
	if !slices.Equal(AlertEvents, []string{AlertVPN, AlertCluster, AlertExpiry, AlertUpdates, AlertRestart, AlertUpdateFailed, AlertWatchdog}) {
		t.Errorf("events: %v", AlertEvents)
	}
}

// A VPN Connection can be monitored (D375): the key is on the VPN
// Connection and common to the members; one that starts on demand is down
// while no traffic goes through it, so it cannot be.
func TestMonitoredVPNConnection(t *testing.T) {
	const text = `
interfaces:
  - label: OUT-0001
    addresses: [192.0.2.1/24]
virtual_routers:
  - name: VR-01
tunnel_interfaces:
  - id: 1
    virtual_router: VR-01
vpn_connections:
  - name: site-b
    monitored: true
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 198.51.100.7
    auth: {local: {method: psk}, peer: {method: psk}, psk: a-key-of-the-site-b}
    ike_profile: p1-default
    ipsec_profile: p2-default
    tunnel_interface: TUN-0001
`
	c, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if !c.VPNConnections[0].Monitored {
		t.Fatal("monitored is not read")
	}
	if ps := said(c); strings.Contains(ps, "monitor") {
		t.Errorf("%s", ps)
	}
	out, _ := c.Marshal()
	if !strings.Contains(string(out), "monitored: true") {
		t.Errorf("not written:\n%s", out)
	}
	c, _ = Parse([]byte(strings.Replace(text, "    monitored: true\n", "", 1)))
	if out, _ := c.Marshal(); strings.Contains(string(out), "monitored") {
		t.Errorf("the default is written:\n%s", out)
	}
	c, _ = Parse([]byte(strings.Replace(text, "    monitored: true\n", "    monitored: true\n    negotiation: on_demand\n", 1)))
	if ps := said(c); !strings.Contains(ps, "VPN Connection site-b: a VPN Connection that starts on demand cannot be monitored") {
		t.Errorf("on demand: %q", ps)
	}
}
