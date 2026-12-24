// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package alerts sends the gateway's alerts by email and to a webhook
// (D375), one at a time, with a few tries each, and never more than one
// per event and object in a set time. vgwd finds the events and raises
// them here; this package decides whether each goes out and sends it.
package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/safefile"
)

// Alert is one message.
type Alert struct {
	// Event is one of config.AlertEvents, or EventTest.
	Event   string    `json:"event"`
	Gateway string    `json:"gateway"`
	Object  string    `json:"object"`
	State   string    `json:"state"`
	Time    time.Time `json:"time"`
	Text    string    `json:"text"`
}

// EventTest is the event of a test alert.
const EventTest = "test"

// The states an alert gives.
const (
	StateDown      = "down"
	StateUp        = "up"
	StateExpires   = "expires"
	StateExpired   = "expired"
	StateWaiting   = "waiting"
	StateNecessary = "necessary"
	StateFailed    = "failed"
	StateTask      = "task"
	StateTest      = "test"
)

// The ways an alert goes out.
const (
	ChannelEmail   = "email"
	ChannelWebhook = "webhook"
)

// The limits (no storms).
const (
	// MinGap: a state that changes back sooner waits that long, so that a
	// tunnel that goes down and up again and again sends one alert each
	// MinGap at most.
	MinGap = 5 * time.Minute
	// Daily is the time between two alerts of a state that lasts (an
	// expiry, updates that wait, a restart that is necessary).
	Daily = 24 * time.Hour
	// StormMax alerts at most in each StormWindow, together. The others
	// wait: vgwd raises them again at its next look.
	StormMax    = 20
	StormWindow = 10 * time.Minute
	// Tries of each way, with the waits between them.
	Tries = 3
	// keep is how long the mark of an alert that is said once is kept.
	keep = 60 * 24 * time.Hour
	// MaxHistory alerts are kept for the status.
	MaxHistory = 50
	queueSize  = 100
)

// FileName is the file in vgwd's state directory: what was sent, and the
// marks that keep an alert from going out again after a restart.
const FileName = "alerts.json"

// Result is what one way did with an alert.
type Result struct {
	Channel string `json:"channel"`
	Tries   int    `json:"tries"`
	Error   string `json:"error,omitempty"`
}

// Record is an alert as the status shows it. No Results: it is still
// being sent.
type Record struct {
	ID int `json:"id"`
	Alert
	Results []Result `json:"results,omitempty"`
}

// mark is the last alert of an event and object.
type mark struct {
	State string    `json:"state"`
	At    time.Time `json:"at"`
}

type saved struct {
	Marks   map[string]mark `json:"marks"`
	History []Record        `json:"history"`
	Next    int             `json:"next"`
}

// Alerter decides and sends.
type Alerter struct {
	dir  string
	host func() string

	now     func() time.Time
	sendOne func(ctx context.Context, channel string, s *config.Alerts, a Alert) error
	waits   []time.Duration
	// Trust gives the trusted CAs of the PKI.
	Trust Trust

	mu       sync.Mutex
	settings *config.Alerts
	// known: settings were given. Before, an alert is held in early.
	known bool
	early []Alert
	st    saved
	queue chan int
	held  bool // StormMax was reached in this window: said in the log once
}

// New is an Alerter that keeps its file in dir; host gives the gateway's
// name for each alert.
func New(dir string, host func() string) *Alerter {
	a := &Alerter{dir: dir, host: host, now: time.Now, waits: []time.Duration{10 * time.Second, time.Minute}, queue: make(chan int, queueSize)}
	a.sendOne = a.send
	a.st = saved{Marks: map[string]mark{}, Next: 1}
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if err == nil {
		var s saved
		if json.Unmarshal(b, &s) == nil {
			if s.Marks == nil {
				s.Marks = map[string]mark{}
			}
			if s.Next < 1 {
				s.Next = 1
			}
			a.st = s
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		log.Printf("alerts: %v", err)
	}
	return a
}

// SetSettings gives the settings of the running configuration.
func (a *Alerter) SetSettings(s *config.Alerts) {
	a.mu.Lock()
	a.settings = s
	early := a.early
	a.known, a.early = true, nil
	a.mu.Unlock()
	for _, al := range early {
		a.Raise(al)
	}
}

// Settings are the settings given last.
func (a *Alerter) Settings() *config.Alerts {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings
}

// kinds: how often each event may send for the same object.
const (
	level = iota // when its state changes
	daily        // once a day while it lasts
	once         // once
)

func kindOf(event string) int {
	switch event {
	case config.AlertVPN, config.AlertCluster:
		return level
	case config.AlertUpdateFailed, config.AlertWatchdog:
		return once
	}
	return daily
}

func key(event, object string) string { return event + "\x00" + object }

// Raise sends an alert unless its event is off, or one for the same event
// and object went out within its time. It reports whether it is sent. An
// alert that is held for the storm limit is not marked: the next raise of
// it may send it.
func (a *Alerter) Raise(al Alert) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.known {
		// Raised before vgwd's first look read the settings.
		if len(a.early) < queueSize {
			a.early = append(a.early, al)
		}
		return false
	}
	if !a.settings.Sends(al.Event) {
		return false
	}
	now := a.now()
	k := key(al.Event, al.Object)
	m, ok := a.st.Marks[k]
	switch kindOf(al.Event) {
	case level:
		if !ok && al.State == StateUp {
			// The first look: up is how it should be, nothing to say. No
			// time: nothing was sent that a change must wait for.
			a.st.Marks[k] = mark{State: al.State}
			a.save()
			return false
		}
		if ok && (m.State == al.State || now.Sub(m.At) < MinGap) {
			return false
		}
	case daily:
		if ok && now.Sub(m.At) < Daily {
			return false
		}
	case once:
		if ok {
			return false
		}
	}
	recent := 0
	for _, r := range a.st.History {
		if r.Event != EventTest && now.Sub(r.Time) < StormWindow {
			recent++
		}
	}
	if recent >= StormMax {
		if !a.held {
			log.Printf("alerts: %d alerts in %v: the gateway holds the others and sends them later", StormMax, StormWindow)
			a.held = true
		}
		return false
	}
	a.held = false
	a.st.Marks[k] = mark{State: al.State, At: now}
	a.record(&al, now)
	id := a.st.History[len(a.st.History)-1].ID
	a.save()
	select {
	case a.queue <- id:
	default:
		a.result(id, []Result{{Error: "the gateway had too many alerts to send at the same time"}})
	}
	return true
}

// record adds an alert to the history, with its gateway and time.
func (a *Alerter) record(al *Alert, now time.Time) {
	if al.Gateway == "" && a.host != nil {
		al.Gateway = a.host()
	}
	if al.Time.IsZero() {
		al.Time = now
	}
	a.st.History = append(a.st.History, Record{ID: a.st.Next, Alert: *al})
	a.st.Next++
	if n := len(a.st.History); n > MaxHistory {
		a.st.History = append([]Record(nil), a.st.History[n-MaxHistory:]...)
	}
	for k, m := range a.st.Marks {
		if kindOf(k[:indexNul(k)]) != level && now.Sub(m.At) > keep {
			delete(a.st.Marks, k)
		}
	}
}

func indexNul(k string) int {
	for i := 0; i < len(k); i++ {
		if k[i] == 0 {
			return i
		}
	}
	return len(k)
}

// Forget drops the marks of an event whose objects are not in keep: a VPN
// Connection that is no longer monitored, a member that left the cluster.
func (a *Alerter) Forget(event string, keep map[string]bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	changed := false
	for k := range a.st.Marks {
		if i := indexNul(k); k[:i] == event && i < len(k) && !keep[k[i+1:]] {
			delete(a.st.Marks, k)
			changed = true
		}
	}
	if changed {
		a.save()
	}
}

// save writes the file; called with a.mu held.
func (a *Alerter) save() {
	if a.dir == "" {
		return
	}
	b, err := json.Marshal(a.st)
	if err == nil {
		err = safefile.Write(filepath.Join(a.dir, FileName), b, 0o600)
	}
	if err != nil {
		log.Printf("alerts: %v", err)
	}
}

// result records what the ways did with alert id.
func (a *Alerter) result(id int, res []Result) {
	for i := range a.st.History {
		if a.st.History[i].ID == id {
			a.st.History[i].Results = res
		}
	}
	a.save()
}

// Status is the alerts kept, the newest first.
func (a *Alerter) Status() []Record {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := append([]Record(nil), a.st.History...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

// Run sends the alerts that are raised, one after the other, until ctx ends.
func (a *Alerter) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-a.queue:
			a.mu.Lock()
			var al Alert
			for _, r := range a.st.History {
				if r.ID == id {
					al = r.Alert
				}
			}
			s := a.settings
			a.mu.Unlock()
			res := a.deliver(ctx, s, al, Tries)
			for _, r := range res {
				if r.Error != "" {
					log.Printf("alerts: %s alert %q not sent by %s after %d tries: %s", al.Event, al.Headline(), r.Channel, r.Tries, r.Error)
				} else {
					log.Printf("alerts: %s alert %q sent by %s", al.Event, al.Headline(), r.Channel)
				}
			}
			a.mu.Lock()
			a.result(id, res)
			a.mu.Unlock()
		}
	}
}

// channels are the ways that the settings send by.
func channels(s *config.Alerts) []string {
	var out []string
	if s != nil && s.Email != nil {
		out = append(out, ChannelEmail)
	}
	if s != nil && s.Webhook != nil {
		out = append(out, ChannelWebhook)
	}
	return out
}

// deliver sends al each way, each up to tries times.
func (a *Alerter) deliver(ctx context.Context, s *config.Alerts, al Alert, tries int) []Result {
	var out []Result
	for _, ch := range channels(s) {
		r := Result{Channel: ch}
		for r.Tries < tries {
			if r.Tries > 0 {
				wait := a.waits[min(r.Tries-1, len(a.waits)-1)]
				select {
				case <-ctx.Done():
					r.Error = "vgwd stopped"
					out = append(out, r)
					return out
				case <-time.After(wait):
				}
			}
			r.Tries++
			err := a.sendOne(ctx, ch, s, al)
			if err == nil {
				r.Error = ""
				break
			}
			r.Error = err.Error()
		}
		out = append(out, r)
	}
	return out
}

func (a *Alerter) send(ctx context.Context, channel string, s *config.Alerts, al Alert) error {
	switch channel {
	case ChannelEmail:
		return SendEmail(ctx, s.Email, a.Trust, al)
	case ChannelWebhook:
		return SendWebhook(ctx, s.Webhook, a.Trust, al)
	}
	return errors.New("no such way to send")
}

// Test sends a test alert now with the settings s (the candidate's, so
// that an admin can test them before the commit), each way one time, and
// answers what each way did. by is who asked.
func (a *Alerter) Test(ctx context.Context, s *config.Alerts, by string) []Result {
	if len(channels(s)) == 0 {
		return []Result{{Error: "there is no email server and no webhook in the settings"}}
	}
	a.mu.Lock()
	now := a.now()
	al := Alert{Event: EventTest, State: StateTest}
	if a.host != nil {
		al.Gateway = a.host()
	}
	al.Object = al.Gateway
	al.Text = "This is a test alert from " + al.Gateway + ", sent by " + by + ". The settings of the alerts work."
	a.record(&al, now)
	id := a.st.History[len(a.st.History)-1].ID
	a.save()
	a.mu.Unlock()
	res := a.deliver(ctx, s, al, 1)
	a.mu.Lock()
	a.result(id, res)
	a.mu.Unlock()
	return res
}
