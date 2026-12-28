// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/localzone"
)

// The Alerts tab of Management (D375): email and webhook settings, the
// events that send an alert, a test alert, and the alerts this gateway
// sent.

type alertEmail struct {
	Server    string   `json:"server"`
	Port      int      `json:"port,omitempty"`
	Security  string   `json:"security,omitempty"`
	TrustedCA string   `json:"trusted_ca,omitempty"`
	User      string   `json:"user,omitempty"`
	Password  string   `json:"password,omitempty"`
	From      string   `json:"from"`
	To        []string `json:"to"`
}

type alertWebhook struct {
	URL       string `json:"url"`
	TrustedCA string `json:"trusted_ca,omitempty"`
	Secret    string `json:"secret,omitempty"`
}

type alertSettings struct {
	Enabled    bool          `json:"enabled"`
	Email      *alertEmail   `json:"email,omitempty"`
	Webhook    *alertWebhook `json:"webhook,omitempty"`
	Off        []string      `json:"events_off,omitempty"`
	AllUpdates bool          `json:"all_updates,omitempty"`
}

type alertResult struct {
	Channel string `json:"channel"`
	Tries   int    `json:"tries"`
	Error   string `json:"error"`
}

type sentAlert struct {
	ID      int           `json:"id"`
	Event   string        `json:"event"`
	Gateway string        `json:"gateway"`
	Object  string        `json:"object"`
	State   string        `json:"state"`
	Time    time.Time     `json:"time"`
	Text    string        `json:"text"`
	Results []alertResult `json:"results"`
}

// When is the time of the alert, in the gateway's time zone.
func (a sentAlert) When() string { return localzone.In(a.Time).Format("2006-01-02 15:04:05") }

type alertsData struct {
	Alerts     alertSettings `json:"alerts"`
	Running    bool          `json:"running"`
	Events     []string      `json:"events"`
	Monitored  []string      `json:"monitored"`
	TrustedCAs []string      `json:"trusted_cas"`
	Sent       []sentAlert   `json:"sent"`
	// Results of a test alert, just sent.
	Tested []alertResult `json:"-"`
}

// alertEventNames are the events in words, for the check boxes.
var alertEventNames = map[string][2]string{
	"vpn":           {"Monitored VPN Connections", "A VPN Connection with Monitored set goes down for more than one minute, and comes up again."},
	"cluster":       {"Cluster", "The other member of the cluster does not answer for more than one minute, and answers again."},
	"expiry":        {"Expiry", "A certificate, a CA or a CRL expires in 30 days or less. One alert each day at most."},
	"updates":       {"Updates", "Updates of the operating system wait. One alert each day at most."},
	"restart":       {"Restart Necessary", "An installed update makes a restart of the gateway necessary. One alert each day at most."},
	"update_failed": {"Scheduled Update Failed", "A scheduled update of the gateway failed."},
	"watchdog":      {"Watchdog", "The watchdog left a task for an admin: it could not repair a service."},
}

// alertEvent is one check box.
type alertEvent struct {
	Name, Label, Hint string
	On                bool
}

// EventBoxes are the events with their state.
func (d *alertsData) EventBoxes() []alertEvent {
	var out []alertEvent
	for _, e := range d.Events {
		n := alertEventNames[e]
		if n[0] == "" {
			n[0] = e
		}
		on := true
		for _, o := range d.Alerts.Off {
			if o == e {
				on = false
			}
		}
		out = append(out, alertEvent{Name: e, Label: n[0], Hint: n[1], On: on})
	}
	return out
}

// Email is the email part, an empty one when there is none.
func (d *alertsData) Email() alertEmail {
	if d.Alerts.Email == nil {
		return alertEmail{}
	}
	return *d.Alerts.Email
}

// Webhook is the webhook part, an empty one when there is none.
func (d *alertsData) Webhook() alertWebhook {
	if d.Alerts.Webhook == nil {
		return alertWebhook{}
	}
	return *d.Alerts.Webhook
}

// Recipients are the five fields, the empty ones too.
func (d *alertsData) Recipients() []struct {
	N    int
	Addr string
} {
	to := d.Email().To
	out := make([]struct {
		N    int
		Addr string
	}, 5)
	for i := range out {
		out[i].N = i + 1
		if i < len(to) {
			out[i].Addr = to[i]
		}
	}
	return out
}

// HasPassword and HasSecret: a secret is stored (the placeholder came).
func (d *alertsData) HasPassword() bool { return d.Email().Password != "" }
func (d *alertsData) HasSecret() bool   { return d.Webhook().Secret != "" }

func (s *Server) alertsLoad(tok string, p *page, r *http.Request) *alertsData {
	d := &alertsData{}
	if status, err := s.API.Do("GET", "/api/v1/alerts", tok, nil, d); err != nil || status != http.StatusOK {
		p.Error = "The settings of the alerts could not be read."
	}
	said, problems, notice := p.Error, p.Problems, p.Notice
	p.Tab = "alerts"
	s.loadSystem(tok, p, r)
	if said != "" || len(problems) > 0 {
		p.Error, p.Problems = said, problems
	}
	if notice != "" {
		p.Notice = notice
	}
	return d
}

func (s *Server) alertsPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Alerts", "alerts")
	if !ok {
		return
	}
	// The part of the page that is open (D381); the template checks it.
	p.Sub = r.URL.Query().Get("sub")
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration. It takes effect when you commit."
	}
	p.Alerts = s.alertsLoad(tok, &p, r)
	s.render(w, http.StatusOK, "alerts.html", p)
}

func (s *Server) alertsPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Alerts", "alerts")
	if !ok {
		return
	}
	p.Sub = r.URL.Query().Get("sub")
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	if r.PostFormValue("action") == "test" {
		// The result and the list are on Sent Alerts.
		p.Sub = "sent"
		ans := struct {
			OK      bool          `json:"ok"`
			Message string        `json:"message"`
			Results []alertResult `json:"results"`
		}{}
		status, err := s.API.Do("POST", "/api/v1/alerts/test", tok, nil, &ans)
		d := s.alertsLoad(tok, &p, r)
		switch {
		case err != nil:
			p.Error = "The gateway did not answer."
		case status != http.StatusOK:
			p.Error = "The test alert could not be sent. " + ans.Message
		default:
			d.Tested = ans.Results
			var good []string
			for _, res := range ans.Results {
				if res.Error == "" && res.Channel != "" {
					good = append(good, res.Channel)
				}
			}
			if len(good) > 0 {
				p.Notice = "The gateway sent the test alert by " + strings.Join(good, " and ") + "."
			}
			if !ans.OK {
				p.Error = sentence(ans.Message)
			}
			// The test is in the list now.
			d2 := &alertsData{}
			if st, err := s.API.Do("GET", "/api/v1/alerts", tok, nil, d2); err == nil && st == http.StatusOK {
				d.Sent = d2.Sent
			}
		}
		p.Alerts = d
		s.render(w, http.StatusOK, "alerts.html", p)
		return
	}
	d := s.alertsLoad(tok, &p, r)
	in := alertSettings{Enabled: f("enabled") != "", AllUpdates: f("all_updates") != ""}
	if server := f("email_server"); server != "" {
		e := &alertEmail{Server: server, Security: f("email_security"), TrustedCA: f("email_trusted_ca"), User: f("email_user"),
			Password: r.PostFormValue("email_password"), From: f("email_from"), To: []string{}}
		if e.Security == "starttls" {
			e.Security = ""
		}
		if v := f("email_port"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				p.Error = "The port must be a number from 1 to 65535."
			}
			e.Port = n
		}
		for _, to := range r.PostForm["recipient"] {
			if to = strings.TrimSpace(to); to != "" {
				e.To = append(e.To, to)
			}
		}
		// An empty field keeps the stored password; without a login there
		// is none.
		if e.Password == "" && d.HasPassword() {
			e.Password = "********"
		}
		if e.User == "" {
			e.Password = ""
		}
		in.Email = e
	}
	if u := f("webhook_url"); u != "" {
		h := &alertWebhook{URL: u, TrustedCA: f("webhook_trusted_ca"), Secret: r.PostFormValue("webhook_secret")}
		if h.Secret == "" && d.HasSecret() && f("webhook_remove_secret") == "" {
			h.Secret = "********"
		}
		in.Webhook = h
	}
	on := map[string]bool{}
	for _, e := range r.PostForm["event"] {
		on[e] = true
	}
	for _, e := range d.Events {
		if !on[e] {
			in.Off = append(in.Off, e)
		}
	}
	if p.Error == "" {
		var ans configResult
		status, err := s.API.Do("PUT", "/api/v1/alerts", tok, in, &ans)
		if p.result(status, err, ans) {
			http.Redirect(w, r, withSub("/management/alerts?done=saved", r), http.StatusSeeOther)
			return
		}
	}
	// Shown again as typed, the secrets not.
	if in.Email != nil && in.Email.Password != "********" {
		in.Email.Password = ""
	}
	if in.Webhook != nil && in.Webhook.Secret != "********" {
		in.Webhook.Secret = ""
	}
	d.Alerts = in
	p.Alerts = d
	s.render(w, http.StatusOK, "alerts.html", p)
}

// sentence gives a message of the gateway a capital letter and a full stop.
func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	s = strings.ToUpper(s[:1]) + s[1:]
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}
