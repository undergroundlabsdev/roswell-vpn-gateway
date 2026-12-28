// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/alerts"
	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/engine"
	"roswell-vpn-gateway/internal/localzone"
	"roswell-vpn-gateway/internal/pkistore"
	"roswell-vpn-gateway/internal/watch"
)

// Alerts (D375). vgwd looks every AlertEvery at what can need an admin
// and raises an alert for each event; package alerts decides whether it
// goes out (one per event and object in a set time) and sends it by email
// and to the webhook, from vgwd itself. vgwd runs in the default routing
// instance, which is the management's: the connections go out there, as
// those of the cluster channel do.

const (
	// AlertEvery is how often vgwd looks.
	AlertEvery = 15 * time.Second
	// DownAfter: a monitored VPN Connection, or the other member of the
	// cluster, counts as down when it was down that long.
	DownAfter = 60 * time.Second
	// StartGrace: in the first minutes after vgwd starts, the tunnels and
	// the cluster channel come up; nothing counts as down before.
	StartGrace = 3 * time.Minute
)

// alertWatch is what the looks keep from one to the next, in memory.
type alertWatch struct {
	started   time.Time
	downSince map[string]time.Time
	peerDown  time.Time
	// The last outage that counted, of each VPN Connection and of the other
	// member: the alert "up" says it at each look, as Raise can hold it for
	// MinGap and the next look raises it again (D386).
	wasDown map[string]outage
	peerWas outage
}

// outage is from the first look that saw something down to the first look
// that saw it up again.
type outage struct{ from, to time.Time }

func newAlertWatch(started time.Time) *alertWatch {
	return &alertWatch{started: started, downSince: map[string]time.Time{}, wasDown: map[string]outage{}}
}

// ended keeps an outage that ends now, if it counted (it lasted DownAfter)
// or nothing is kept: a short drop after an outage does not take its place.
func ended(kept outage, from, now time.Time) outage {
	if now.Sub(from) >= DownAfter || kept.from.IsZero() {
		return outage{from: from, to: now}
	}
	return kept
}

// span says an outage for an alert's text.
func (o outage) span() string {
	return downFor(o.to.Sub(o.from)) + ", from " + when(o.from) + " to " + when(o.to) + "."
}

// when writes a time for an alert's text, in the gateway's time zone.
func when(t time.Time) string { return localzone.In(t).Format("2006-01-02 15:04:05 MST") }

// downFor says how long something was down, in words.
func downFor(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return strconv.Itoa(int(d.Seconds())) + " seconds"
	case d < 2*time.Hour:
		return strconv.Itoa(int(d.Minutes())) + " minutes"
	}
	return strconv.Itoa(int(d.Hours())) + " hours"
}

// vpnAlerts gives the state of each monitored VPN Connection that is up or
// down on this member, and the names of all monitored ones.
func (w *alertWatch) vpnAlerts(host string, run *config.Config, tunnels []engine.TunnelStatus, now time.Time) ([]alerts.Alert, map[string]bool) {
	state := map[string]string{}
	for _, t := range tunnels {
		state[t.Name] = t.State
	}
	var out []alerts.Alert
	keep := map[string]bool{}
	for _, v := range run.VPNConnections {
		if !v.Monitored {
			continue
		}
		keep[v.Name] = true
		var why string
		switch state[v.Name] {
		case engine.StateUp:
			if since, was := w.downSince[v.Name]; was {
				w.wasDown[v.Name] = ended(w.wasDown[v.Name], since, now)
				delete(w.downSince, v.Name)
			}
			text := "VPN Connection " + v.Name + " is up again on " + host + "."
			if o, ok := w.wasDown[v.Name]; ok {
				text += " It was down for " + o.span()
			}
			out = append(out, alerts.Alert{Event: config.AlertVPN, Gateway: host, Object: v.Name, State: alerts.StateUp, Time: now, Text: text})
			continue
		case engine.StateDown:
			why = "It has no IKE SA with its peer."
		case engine.StateP1:
			why = "It has an IKE SA, but no CHILD SA is installed."
		case engine.StateWaiting:
			why = "The host name of its peer has no address."
		default:
			// Disabled, standby, not on this member, or not known: this
			// member says nothing about it.
			delete(w.downSince, v.Name)
			delete(w.wasDown, v.Name)
			continue
		}
		since, ok := w.downSince[v.Name]
		if !ok {
			since = now
			w.downSince[v.Name] = now
		}
		if now.Sub(since) < DownAfter || now.Sub(w.started) < StartGrace {
			continue
		}
		out = append(out, alerts.Alert{Event: config.AlertVPN, Gateway: host, Object: v.Name, State: alerts.StateDown, Time: now,
			Text: "VPN Connection " + v.Name + " is down on " + host + ". " + why + " It is down since " + when(since) + ". Look at Status, VPN Tunnels."})
	}
	for name := range w.downSince {
		if !keep[name] {
			delete(w.downSince, name)
		}
	}
	for name := range w.wasDown {
		if !keep[name] {
			delete(w.wasDown, name)
		}
	}
	return out, keep
}

// peerAnswer is what this member knows of the other member's answers.
type peerAnswer struct {
	clustered, known, ok bool
	name, detail         string
}

// peerAnswerNow reads it from the cluster's part of vgwd.
func (c *clusterCtl) peerAnswerNow() peerAnswer {
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil || st.Mode != cluster.ModeClustered || st.Peer == nil {
		return peerAnswer{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p := peerAnswer{clustered: true, name: st.Peer.Name, known: !c.seen.at.IsZero(), ok: c.seen.ok, detail: c.seen.detail}
	if p.name == "" {
		p.name = st.Peer.UUID
	}
	return p
}

// memberAlert gives the state of the other member, when it is known.
func (w *alertWatch) memberAlert(host string, p peerAnswer, now time.Time) *alerts.Alert {
	if !p.clustered || !p.known {
		w.peerDown, w.peerWas = time.Time{}, outage{}
		return nil
	}
	if p.ok {
		if !w.peerDown.IsZero() {
			w.peerWas = ended(w.peerWas, w.peerDown, now)
			w.peerDown = time.Time{}
		}
		text := "The cluster member " + p.name + " answers " + host + " again."
		if !w.peerWas.from.IsZero() {
			text += " It did not answer for " + w.peerWas.span()
		}
		return &alerts.Alert{Event: config.AlertCluster, Gateway: host, Object: p.name, State: alerts.StateUp, Time: now, Text: text}
	}
	if w.peerDown.IsZero() {
		w.peerDown = now
	}
	if now.Sub(w.peerDown) < DownAfter || now.Sub(w.started) < StartGrace {
		return nil
	}
	text := "The cluster member " + p.name + " does not answer " + host + " since " + when(w.peerDown) + "."
	if p.detail != "" {
		text += " The reason: " + p.detail + "."
	}
	text += " The configuration and the certificates go to it when it answers again."
	return &alerts.Alert{Event: config.AlertCluster, Gateway: host, Object: p.name, State: alerts.StateDown, Time: now, Text: text}
}

// expiryAlerts gives what expires in 30 days or has expired. shared: this
// member also says what the cluster shares (the PKI); each member always
// says its own certificates.
func expiryAlerts(host string, list []control.Expiry, shared bool, now time.Time) []alerts.Alert {
	var out []alerts.Alert
	for _, e := range list {
		own := memberOwn(e)
		if !own && !shared {
			continue
		}
		what := e.Kind
		if e.Name != "" {
			what += " " + e.Name
		}
		if own {
			what += " of " + host
		}
		a := alerts.Alert{Event: config.AlertExpiry, Gateway: host, Object: what, Time: now}
		if e.Expired {
			a.State = alerts.StateExpired
			a.Text = "The " + what + " expired on " + localzone.In(e.At).Format("2006-01-02") + ". Renew or replace it (Certificates)."
		} else {
			a.State = alerts.StateExpires
			a.Text = fmt.Sprintf("The %s expires on %s, in %d days. Renew or replace it before then (Certificates).", what, localzone.In(e.At).Format("2006-01-02"), int(e.At.Sub(now).Hours()/24))
		}
		out = append(out, a)
	}
	return out
}

// updateAlerts gives the updates that wait (security updates alone unless
// all is set) and a restart that is necessary.
func updateAlerts(host string, u *control.Updates, all bool) []alerts.Alert {
	if u == nil {
		return nil
	}
	var out []alerts.Alert
	if u.Security > 0 || (all && u.Total > 0) {
		names := strings.Join(u.Packages, ", ")
		if len(u.Packages) > 20 {
			names = strings.Join(u.Packages[:20], ", ") + " and " + strconv.Itoa(len(u.Packages)-20) + " more"
		}
		out = append(out, alerts.Alert{Event: config.AlertUpdates, Gateway: host, Object: "operating system", State: alerts.StateWaiting,
			Text: fmt.Sprintf("%d updates of the operating system wait on %s, %d of them security updates: %s. Install them on the page Maintenance, Updates.", u.Total, host, u.Security, names)})
	}
	if u.Reboot {
		out = append(out, alerts.Alert{Event: config.AlertRestart, Gateway: host, Object: host, State: alerts.StateNecessary,
			Text: "An installed update makes a restart of " + host + " necessary. Restart it at a time with little traffic (Maintenance, Restart and Shut Down)."})
	}
	return out
}

// watchdogAlerts gives the tasks that the watchdog left for an admin, and
// their services: the mark of a task that is done is forgotten, so that
// the next one of the same service sends an alert again.
func watchdogAlerts(host string, st watch.Status) ([]alerts.Alert, map[string]bool) {
	var out []alerts.Alert
	keep := map[string]bool{}
	for _, p := range st.Problems {
		keep[p.What] = true
		out = append(out, alerts.Alert{Event: config.AlertWatchdog, Gateway: host, Object: p.What, State: alerts.StateTask,
			Text: "The watchdog of " + host + " left a task for an admin: " + p.What + ": " + strings.TrimSuffix(p.Text, ".") + ". Look at Overview, or run \"vgw show watchdog\"."})
	}
	return out, keep
}

// updateFailedAlert is the alert of a scheduled update that failed (D374):
// run names the run (its start, for example), why says what failed.
func updateFailedAlert(host, run, why string) alerts.Alert {
	return alerts.Alert{Event: config.AlertUpdateFailed, Gateway: host, Object: run, State: alerts.StateFailed,
		Text: "The scheduled update of " + host + " that started at " + run + " failed: " + strings.TrimSuffix(why, ".") + ". Look at Maintenance, Updates."}
}

// alertUpdateFailed is for the update schedule (D374): call it when a
// scheduled update failed, with a name of its run that is the same each
// time it is told (its start in RFC 3339, for example) and the reason. One
// run sends one alert, also when it is told again after a restart of vgwd.
func (d *daemon) alertUpdateFailed(run, why string) {
	if d.alerts == nil {
		return
	}
	host, _ := os.Hostname()
	d.alerts.Raise(updateFailedAlert(host, run, why))
}

// sharedSaidHere reports whether this member says what the cluster shares:
// a gateway by itself does, and in a cluster the member with the first
// UUID, or this one while the other does not answer.
func sharedSaidHere(run *config.Config, p peerAnswer) bool {
	if !p.clustered || !p.ok {
		return true
	}
	for _, g := range run.OtherGateways() {
		if g.UUID < run.Gateway() {
			return false
		}
	}
	return true
}

// watchAlerts looks for events until vgwd stops.
func (d *daemon) watchAlerts() {
	w := newAlertWatch(time.Now())
	t := time.NewTicker(AlertEvery)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-t.C:
		}
		d.alertLook(w, time.Now())
	}
}

// alertLook is one look.
func (d *daemon) alertLook(w *alertWatch, now time.Time) {
	d.mu.Lock()
	run, err := d.store.Running()
	if err != nil {
		d.mu.Unlock()
		return
	}
	d.alerts.SetSettings(run.Alerts)
	if !run.Alerts.On() {
		d.mu.Unlock()
		return
	}
	var tunnels []engine.TunnelStatus
	if run.Alerts.Sends(config.AlertVPN) {
		tunnels = d.eng.Tunnels(d.ctx, run)
	}
	d.mu.Unlock()
	host, _ := os.Hostname()
	var raise []alerts.Alert
	vpn, monitored := w.vpnAlerts(host, run, tunnels, now)
	if run.Alerts.Sends(config.AlertVPN) {
		raise = append(raise, vpn...)
		d.alerts.Forget(config.AlertVPN, monitored)
	}
	peer := d.cluster.peerAnswerNow()
	if a := w.memberAlert(host, peer, now); a != nil {
		raise = append(raise, *a)
	}
	if !peer.clustered {
		d.alerts.Forget(config.AlertCluster, nil)
	}
	raise = append(raise, expiryAlerts(host, d.expiries(now), sharedSaidHere(run, peer), now)...)
	raise = append(raise, updateAlerts(host, d.updates.get(), run.Alerts.AllUpdates)...)
	if st, err := watch.ReadStatus(d.lx.SysRoot); err == nil && now.Sub(st.Updated) < 2*time.Minute {
		tasks, keep := watchdogAlerts(host, st)
		raise = append(raise, tasks...)
		d.alerts.Forget(config.AlertWatchdog, keep)
	}
	for _, a := range raise {
		d.alerts.Raise(a)
	}
}

// opAlerts answers OpAlerts without vgwd's lock: a test may take a minute.
// Sub status: the alerts sent, as JSON in Text. Sub test: a test alert
// with the candidate's settings, its results as JSON in Text.
func (d *daemon) opAlerts(req control.Request) control.Response {
	switch req.Sub {
	case "status":
		b, err := json.Marshal(d.alerts.Status())
		if err != nil {
			return fail("%v", err)
		}
		return control.Response{OK: true, Text: string(b)}
	case "test":
		d.mu.Lock()
		c, err := d.store.Candidate()
		d.mu.Unlock()
		if err != nil {
			return fail("%v", err)
		}
		// The candidate is kept with its problems; a test takes none.
		check := config.New()
		check.Alerts = c.Alerts
		for _, p := range check.Validate() {
			if p.Where == "Alerts" {
				return fail("%s", p.Text)
			}
		}
		res := d.alerts.Test(d.ctx, c.Alerts, committer(req))
		b, _ := json.Marshal(res)
		resp := control.Response{OK: true, Text: string(b)}
		var failed []string
		for _, r := range res {
			if r.Error != "" {
				if r.Channel != "" {
					failed = append(failed, "by "+r.Channel+": "+r.Error)
				} else {
					failed = append(failed, r.Error)
				}
			}
		}
		if len(failed) > 0 {
			resp.OK, resp.Error = false, "the test alert was not sent "+strings.Join(failed, "; ")
		}
		log.Print(auditLine(req, "test alert: "+auditOutcome(resp)))
		return resp
	}
	return fail("unknown alerts operation %q", req.Sub)
}

// alertsPKIProblems: a trusted CA that the alerts name and the PKI does not have.
func alertsPKIProblems(c *config.Config, sn *pkistore.Snapshot) []string {
	var out []string
	if a := c.Alerts; a != nil {
		if a.Email != nil && a.Email.TrustedCA != "" && sn.Anchor(a.Email.TrustedCA) == nil {
			out = append(out, fmt.Sprintf("Alerts: trusted CA %q of the email server is not in the PKI", a.Email.TrustedCA))
		}
		if a.Webhook != nil && a.Webhook.TrustedCA != "" && sn.Anchor(a.Webhook.TrustedCA) == nil {
			out = append(out, fmt.Sprintf("Alerts: trusted CA %q of the webhook is not in the PKI", a.Webhook.TrustedCA))
		}
	}
	return out
}
