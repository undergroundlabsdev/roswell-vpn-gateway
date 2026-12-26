// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"roswell-vpn-gateway/internal/model"
)

// Alerts tell admins by email, by a webhook or both when something on the
// gateway needs them (D375). It is the cluster's: each member sends the
// alerts of its own events, with the same settings.
type Alerts struct {
	Enabled bool          `yaml:"enabled,omitempty" json:"enabled"`
	Email   *AlertEmail   `yaml:"email,omitempty" json:"email,omitempty"`
	Webhook *AlertWebhook `yaml:"webhook,omitempty" json:"webhook,omitempty"`
	// Off are the events that send no alert. Empty: every event sends one.
	Off []string `yaml:"events_off,omitempty" json:"events_off,omitempty"`
	// AllUpdates: updates that wait send an alert also when none of them
	// is a security update. Not set: only security updates do.
	AllUpdates bool `yaml:"all_updates,omitempty" json:"all_updates,omitempty"`
}

// AlertEmail sends each alert as a plain text email through an SMTP server.
type AlertEmail struct {
	// Server: an IP address or a host name. Port: 587 for STARTTLS, 465
	// for TLS and 25 without TLS when not given.
	Server string `yaml:"server" json:"server"`
	Port   int    `yaml:"port,omitempty" json:"port,omitempty"`
	// Security: starttls (the default), tls or none.
	Security string `yaml:"security,omitempty" json:"security,omitempty"`
	// TrustedCA: the PKI's trusted CA that issued the certificate of the
	// server. Not set: the public CAs of the operating system.
	TrustedCA string `yaml:"trusted_ca,omitempty" json:"trusted_ca,omitempty"`
	// User and Password: the mail account, when the server asks for a login.
	User     string `yaml:"user,omitempty" json:"user,omitempty"`
	Password string `yaml:"password,omitempty" json:"password,omitempty"`
	// From is the sender address; To one to five recipients.
	From string   `yaml:"from" json:"from"`
	To   []string `yaml:"to" json:"to"`
}

// AlertWebhook sends each alert as JSON in an HTTPS POST to URL. With a
// Secret, the request has the header X-Roswell-Signature-256:
// sha256=<HMAC-SHA256 of the body with the secret, in hexadecimal>.
type AlertWebhook struct {
	URL       string `yaml:"url" json:"url"`
	TrustedCA string `yaml:"trusted_ca,omitempty" json:"trusted_ca,omitempty"`
	Secret    string `yaml:"secret,omitempty" json:"secret,omitempty"`
}

// The security of the connection to the SMTP server.
const (
	AlertSTARTTLS = "starttls"
	AlertTLS      = "tls"
	AlertNoTLS    = "none"
)

// The events that send an alert, by their names in events_off.
const (
	// AlertVPN: a Monitored VPN Connection goes down, and comes up again.
	AlertVPN = "vpn"
	// AlertCluster: the other member of the cluster does not answer, and
	// answers again.
	AlertCluster = "cluster"
	// AlertExpiry: a certificate, a CA or a CRL expires in 30 days or less.
	AlertExpiry = "expiry"
	// AlertUpdates: updates of the operating system wait.
	AlertUpdates = "updates"
	// AlertRestart: an installed update makes a restart necessary.
	AlertRestart = "restart"
	// AlertUpdateFailed: a scheduled update failed (D374).
	AlertUpdateFailed = "update_failed"
	// AlertWatchdog: the watchdog left a task for an admin (D315).
	AlertWatchdog = "watchdog"
)

// AlertEvents are all the events, in the order the page shows them.
var AlertEvents = []string{AlertVPN, AlertCluster, AlertExpiry, AlertUpdates, AlertRestart, AlertUpdateFailed, AlertWatchdog}

// MaxAlertRecipients is how many addresses an email alert goes to.
const MaxAlertRecipients = 5

// MinWebhookSecret is the length of a new webhook secret, at least.
const MinWebhookSecret = 16

// On reports whether alerts are sent.
func (a *Alerts) On() bool { return a != nil && a.Enabled && (a.Email != nil || a.Webhook != nil) }

// Sends reports whether an event sends an alert.
func (a *Alerts) Sends(event string) bool { return a.On() && !has(a.Off, event) }

// SecurityOf and PortOf give the values with the defaults written out.
func (e *AlertEmail) SecurityOf() string {
	if e.Security == "" {
		return AlertSTARTTLS
	}
	return e.Security
}

func (e *AlertEmail) PortOf() int {
	switch {
	case e.Port != 0:
		return e.Port
	case e.SecurityOf() == AlertTLS:
		return 465
	case e.SecurityOf() == AlertNoTLS:
		return 25
	}
	return 587
}

// SameDestination reports whether the password kept for e may be sent
// where o sends it: the same server, port and account, met the same way
// (the same security and trusted CA, as D293 for LDAP; D386).
func (e *AlertEmail) SameDestination(o *AlertEmail) bool {
	return e != nil && o != nil && strings.EqualFold(e.Server, o.Server) && e.PortOf() == o.PortOf() && e.User == o.User &&
		e.SecurityOf() == o.SecurityOf() && e.TrustedCA == o.TrustedCA
}

// SameDestination reports whether the secret kept for w may be used with
// o: the same address, as typed, and the same trusted CA (D386).
func (w *AlertWebhook) SameDestination(o *AlertWebhook) bool {
	return w != nil && o != nil && w.URL == o.URL && w.TrustedCA == o.TrustedCA
}

// mailbox reports whether s is one email address alone, without a name.
func mailbox(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Name == "" && a.Address == s && len(s) <= 254
}

// printable reports whether s has no control characters.
func printable(s string) bool {
	return !strings.ContainsFunc(s, unicode.IsControl)
}

// webhookURL says what is wrong with the address of a webhook, or "".
func webhookURL(s string) string {
	u, err := url.Parse(s)
	switch {
	case err != nil || len(s) > 2000 || !printable(s) || u.Host == "":
		return "the webhook URL is not a URL (https://host/path)"
	case u.Scheme != "https":
		return "the webhook URL must start with https://. The gateway sends alerts only with TLS"
	case u.User != nil:
		return "the webhook URL must not contain a name or a password. Use the secret"
	case u.Fragment != "":
		return "the webhook URL must not contain a fragment (#)"
	case !syslogAddress(u.Hostname()):
		return "the host of the webhook URL is not an address or a host name"
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "the port of the webhook URL must be a number from 1 to 65535"
		}
	}
	return ""
}

func (c *Config) validateAlerts(ps *problems) {
	for i := range c.VPNConnections {
		if v := &c.VPNConnections[i]; v.Monitored && v.Negotiation == model.NegOnDemand {
			ps.add("VPN Connection "+v.Name, "a VPN Connection that starts on demand cannot be monitored. It is down while no traffic goes through it")
		}
	}
	a := c.Alerts
	if a == nil {
		return
	}
	const where = "Alerts"
	if a.Enabled && a.Email == nil && a.Webhook == nil {
		ps.add(where, "they are enabled, but there is no email server and no webhook to send them to")
	}
	seen := map[string]bool{}
	for _, e := range a.Off {
		switch {
		case !has(AlertEvents, e):
			ps.add(where, "%q is not an event. The events are %s", e, strings.Join(AlertEvents, ", "))
		case seen[e]:
			ps.add(where, "the event %s is in events_off two times", e)
		}
		seen[e] = true
	}
	if e := a.Email; e != nil {
		if !syslogAddress(e.Server) {
			ps.add(where, "the email server %q is not an address or a host name", e.Server)
		}
		if e.Port < 0 || e.Port > 65535 {
			ps.add(where, "the port of the email server must be a number from 1 to 65535")
		}
		switch e.SecurityOf() {
		case AlertSTARTTLS, AlertTLS:
		case AlertNoTLS:
			if e.User != "" || e.Password != "" {
				ps.add(where, "the gateway does not send a password without TLS. Select STARTTLS or TLS, or remove the login")
			}
		default:
			ps.add(where, "the security of the email server must be starttls, tls or none")
		}
		if e.TrustedCA != "" && e.SecurityOf() == AlertNoTLS {
			ps.add(where, "a trusted CA for the email server needs STARTTLS or TLS")
		}
		if len(e.User) > 200 || !printable(e.User) {
			ps.add(where, "the login name of the email server can have up to 200 characters, without line breaks")
		}
		if len(e.Password) > 200 || !printable(e.Password) {
			ps.add(where, "the password of the email server can have up to 200 characters, without line breaks")
		}
		if e.Password != "" && e.User == "" {
			ps.add(where, "there is a password of the email server without a login name")
		}
		if !mailbox(e.From) {
			ps.add(where, "the sender %q is not one email address (name@example.com)", e.From)
		}
		switch {
		case len(e.To) == 0:
			ps.add(where, "type at least one recipient")
		case len(e.To) > MaxAlertRecipients:
			ps.add(where, "the maximum is five recipients")
		}
		to := map[string]bool{}
		for _, r := range e.To {
			if !mailbox(r) {
				ps.add(where, "the recipient %q is not one email address (name@example.com)", r)
			}
			if to[strings.ToLower(r)] {
				ps.add(where, "the recipient %s is in the list two times", r)
			}
			to[strings.ToLower(r)] = true
		}
	}
	if w := a.Webhook; w != nil {
		if why := webhookURL(w.URL); why != "" {
			ps.add(where, "%s", why)
		}
		switch {
		case len(w.Secret) > 200 || !printable(w.Secret):
			ps.add(where, "the webhook secret can have up to 200 characters, without line breaks")
		case w.Secret != "" && w.Secret != Redacted && len(w.Secret) < MinWebhookSecret:
			ps.add(where, "the webhook secret must have at least 16 characters. Random characters are best")
		}
	}
}

// alertsRedacted is a copy of a with the placeholder in place of each secret.
func alertsRedacted(a *Alerts) *Alerts {
	if a == nil {
		return nil
	}
	out := *a
	if a.Email != nil {
		e := *a.Email
		if e.Password != "" {
			e.Password = Redacted
		}
		out.Email = &e
	}
	if a.Webhook != nil {
		w := *a.Webhook
		if w.Secret != "" {
			w.Secret = Redacted
		}
		out.Webhook = &w
	}
	return &out
}

// restoreAlerts puts the stored secrets in place of their placeholders, each
// only for the place it was typed for (as D361 for the directory's).
func (c *Config) restoreAlerts(from ...*Config) (missing []string) {
	a := c.Alerts
	if a == nil {
		return nil
	}
	if a.Email != nil && a.Email.Password == Redacted {
		e := *a.Email
		e.Password = ""
		for _, f := range from {
			if f != nil && f.Alerts != nil && f.Alerts.Email != nil && e.Password == "" {
				if v := f.Alerts.Email.Password; v != Redacted && f.Alerts.Email.SameDestination(&e) {
					e.Password = v
				}
			}
		}
		if e.Password == "" {
			missing = append(missing, "Alerts: type the password of the mail account. The gateway does not have it")
		}
		n := *a
		n.Email = &e
		a = &n
	}
	if a.Webhook != nil && a.Webhook.Secret == Redacted {
		w := *a.Webhook
		w.Secret = ""
		for _, f := range from {
			if f != nil && f.Alerts != nil && f.Alerts.Webhook != nil && w.Secret == "" {
				if v := f.Alerts.Webhook.Secret; v != Redacted && f.Alerts.Webhook.SameDestination(&w) {
					w.Secret = v
				}
			}
		}
		if w.Secret == "" {
			missing = append(missing, "Alerts: type the webhook secret. The gateway does not have it")
		}
		n := *a
		n.Webhook = &w
		a = &n
	}
	c.Alerts = a
	return missing
}

// alertsCAUsers names what uses a trusted CA among the alerts.
func (c *Config) alertsCAUsers(name string) []string {
	var out []string
	if a := c.Alerts; a != nil {
		if a.Email != nil && a.Email.TrustedCA == name {
			out = append(out, "alerts (email server "+a.Email.Server+")")
		}
		if a.Webhook != nil && a.Webhook.TrustedCA == name {
			out = append(out, "alerts (webhook)")
		}
	}
	return out
}
