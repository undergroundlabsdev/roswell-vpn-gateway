// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package watch

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// System is what the watch asks of the operating system.
type System interface {
	// State is systemctl is-active's word for the service: active,
	// inactive, failed, activating, ...
	State(unit string) string
	// Systemctl runs systemctl with a verb (start, restart) on a service.
	Systemctl(verb, unit string) error
	// Probe asks a service whether it answers; busy means it answered
	// that it is in the middle of something long.
	Probe(s Service) (busy bool, err error)
	// MainPID is the service's main process, 0 when none.
	MainPID(unit string) int
	// Terminate asks a process to end.
	Terminate(pid int) error
	// Enabled reports whether a service starts at boot.
	Enabled(unit string) bool
}

// Runner runs the minor daemons: supervise.Manager.
type Runner interface {
	EnsureFunc(name, key string, mk func() *exec.Cmd) bool
	Stop(name string)
	Restart(name string) bool
	Names() []string
}

// The services the watch knows by name.
const (
	VgwdUnit  = "roswell-vgwd.service"
	WatchUnit = "roswell-watch.service"
)

// Limits.
const (
	// FailedProbes in a row (one a check) make a service that no longer
	// answers: with a check every 15 seconds, 45 seconds.
	FailedProbes = 3
	// BusyProbes in a row make vgwd hung although it answers that it is
	// busy: 10 minutes. No commit takes so long.
	BusyProbes = 40
	// DownChecks in a row make a service that is not running: 30
	// seconds, so that one vgwd is restarting is left to it.
	DownChecks = 2
	// MaxActions on one service in RestartWindow; then it is left to an
	// admin, as restarting it again would not help.
	MaxActions    = 3
	RestartWindow = time.Hour
	// StaleWait is how long a replaced file must stay in use before the
	// watch restarts the process: the package's own scripts restart what
	// they replace, and get this long to do it, counted from the end of
	// the install.
	StaleWait = 2 * time.Minute
	// StaleAgain: after a restart for replaced files, the same service
	// waits this long before it is restarted for them again.
	StaleAgain = 30 * time.Minute
)

// Watcher is the watch.
type Watcher struct {
	Root string // the file system's root: "/" or a test's
	Sys  System
	Run  Runner
	Now  func() time.Time
	Log  func(format string, a ...any)
	// Self is the watch's own process, which it never restarts.
	Self int

	units      map[string]*unitState
	stale      map[string]time.Time // a service or daemon running replaced files, since
	staleDone  map[string]time.Time // when it was last restarted for them
	lastPkg    time.Time
	status     Status
	problems   map[string]Problem
	daemonKeys map[string]string
}

type unitState struct {
	fails, busy, down int
	actions           []time.Time
}

func (w *Watcher) init() {
	if w.units == nil {
		w.units = map[string]*unitState{}
		w.stale = map[string]time.Time{}
		w.staleDone = map[string]time.Time{}
		w.problems = map[string]Problem{}
		w.daemonKeys = map[string]string{}
		// What an earlier run did stays on the list: the watch is
		// restarted by every upgrade (found on the lab: the Overview's
		// list was empty after one). What it found is found again.
		if st, err := ReadStatus(w.Root); err == nil {
			w.status.Events = st.Events
		}
	}
	if w.Now == nil {
		w.Now = time.Now
	}
	if w.Log == nil {
		w.Log = func(string, ...any) {}
	}
}

// Daemons runs the minor daemons that are wanted, as they are wanted, and
// stops the others.
func (w *Watcher) Daemons(want Want) {
	w.init()
	keep := map[string]bool{}
	for _, d := range want.Daemons {
		d := d
		keep[d.Name] = true
		key := strings.Join(d.Argv, "\x00") + "\x01" + d.Stamp + "\x01" + d.Prepare
		if w.Run.EnsureFunc(d.Name, key, func() *exec.Cmd {
			if d.Prepare == PrepareSNMPUsers {
				if err := prepareSNMPUsers(w.Root); err != nil {
					w.Log("%s: %v", d.Name, err)
				}
			}
			cmd := exec.Command(d.Argv[0], d.Argv[1:]...)
			cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
			return cmd
		}) {
			if _, ok := w.daemonKeys[d.Name]; ok {
				w.event(d.Name, "restarted", "its settings changed")
			} else {
				w.event(d.Name, "started", "it is configured")
			}
		}
		w.daemonKeys[d.Name] = key
	}
	for _, n := range w.Run.Names() {
		if !keep[n] {
			w.Run.Stop(n)
			delete(w.daemonKeys, n)
			w.event(n, "stopped", "it is no longer configured")
		}
	}
}

// watched lists the services to check: vgwd's own while it starts at
// boot (the machine is converted), and those vgwd wants.
func (w *Watcher) watched(want Want) []Service {
	var out []Service
	if w.Sys.Enabled(VgwdUnit) {
		out = append(out, Service{Unit: VgwdUnit, Probe: ProbeVgwd})
	}
	for _, s := range want.Services {
		if s.Unit != VgwdUnit && s.Unit != WatchUnit {
			out = append(out, s)
		}
	}
	return out
}

// Check looks at each critical service once: it starts one that is not
// running and restarts one that no longer answers.
func (w *Watcher) Check(want Want) {
	w.init()
	seen := map[string]bool{}
	for _, s := range w.watched(want) {
		seen[s.Unit] = true
		u := w.units[s.Unit]
		if u == nil {
			u = &unitState{}
			w.units[s.Unit] = u
		}
		switch st := w.Sys.State(s.Unit); st {
		case "active":
			u.down = 0
			w.clear(s.Unit, "down")
			if s.Probe == "" {
				continue
			}
			busy, err := w.Sys.Probe(s)
			switch {
			case err != nil:
				u.fails++
				u.busy = 0
				if u.fails >= FailedProbes {
					w.act(s.Unit, "restart", fmt.Sprintf("it did not answer for %d seconds (%v)", u.fails*15, err))
					u.fails = 0
				}
			case busy:
				u.fails = 0
				u.busy++
				if u.busy >= BusyProbes {
					w.act(s.Unit, "restart", "it said it was busy for 10 minutes")
					u.busy = 0
				}
			default:
				u.fails, u.busy = 0, 0
				w.clear(s.Unit, "limit")
			}
		case "activating", "deactivating", "reloading", "refreshing":
			u.fails, u.busy = 0, 0
		case "failed":
			u.down++
			if u.down >= DownChecks {
				w.act(s.Unit, "start", "it had failed")
				u.down = 0
			}
		default:
			// vgwd stopped by an admin is left stopped; a service vgwd
			// wants running is started again.
			if s.Unit == VgwdUnit {
				w.problem(s.Unit, "down", "vgwd is stopped; start it with: systemctl start "+VgwdUnit)
				continue
			}
			u.down++
			if u.down >= DownChecks {
				w.act(s.Unit, "start", "it was not running")
				u.down = 0
			}
		}
	}
	for unit := range w.units {
		if !seen[unit] {
			delete(w.units, unit)
			w.clearAll(unit)
		}
	}
	w.save()
}

// act starts or restarts a service, unless it was acted on too often.
func (w *Watcher) act(unit, verb, why string) {
	u := w.units[unit]
	if u == nil {
		u = &unitState{}
		w.units[unit] = u
	}
	now := w.Now()
	keep := u.actions[:0]
	for _, t := range u.actions {
		if now.Sub(t) < RestartWindow {
			keep = append(keep, t)
		}
	}
	u.actions = keep
	if len(u.actions) >= MaxActions {
		w.problem(unit, "limit", fmt.Sprintf("%s %d times in the last hour; left to an admin. Last reason: %s", pastOf(verb), MaxActions, why))
		return
	}
	u.actions = append(u.actions, now)
	if err := w.Sys.Systemctl(verb, unit); err != nil {
		w.problem(unit, "act", fmt.Sprintf("could not be %s: %v", pastOf(verb), err))
		return
	}
	w.clear(unit, "act")
	w.event(unit, pastOf(verb), why)
}

func pastOf(verb string) string {
	if verb == "start" {
		return "started"
	}
	return verb + "ed"
}

// Scan restarts the processes that still run files an upgrade replaced
// (StaleWait after the install), once each StaleAgain.
func (w *Watcher) Scan(want Want) {
	w.init()
	now := w.Now()
	if Packaging(w.Root) {
		w.lastPkg = now
		return
	}
	if !w.lastPkg.IsZero() && now.Sub(w.lastPkg) < StaleWait {
		return
	}
	units := map[string]bool{}
	for _, s := range w.watched(want) {
		units[s.Unit] = true
	}
	daemonOf := map[string]string{}
	for _, d := range want.Daemons {
		daemonOf[d.Argv[0]] = d.Name
	}
	// What runs replaced files now: a service, a minor daemon, or one of
	// vgwd's own children (vgw-api, vgw-web, vgw-cluster).
	type what struct {
		pid   int
		file  string
		unit  string
		child bool // one of vgwd's children
	}
	found := map[string]what{}
	vgwdMain := 0
	if units[VgwdUnit] {
		vgwdMain = w.Sys.MainPID(VgwdUnit)
	}
	for _, p := range Procs(w.Root) {
		if p.PID == w.Self {
			continue
		}
		key, child := "", false
		switch {
		case p.Unit == WatchUnit:
			key = daemonOf[p.Exe]
		case p.Unit == VgwdUnit && units[VgwdUnit] && p.PID != vgwdMain:
			key, child = filepath.Base(p.Exe), true
		case units[p.Unit]:
			key = p.Unit
		}
		if key == "" {
			continue
		}
		if _, ok := found[key]; ok {
			continue
		}
		if stale, file := Stale(w.Root, p.PID); stale {
			found[key] = what{pid: p.PID, file: file, unit: p.Unit, child: child}
		}
	}
	for key := range w.stale {
		if _, ok := found[key]; !ok {
			delete(w.stale, key)
			w.clear(key, "stale")
		}
	}
	for key, f := range found {
		since, ok := w.stale[key]
		if !ok {
			w.stale[key] = now
			continue
		}
		if now.Sub(since) < StaleWait {
			continue
		}
		if t, ok := w.staleDone[key]; ok && now.Sub(t) < StaleAgain {
			w.problem(key, "stale", "still runs "+f.file+", which an upgrade replaced, after a restart")
			continue
		}
		w.staleDone[key] = now
		why := "it ran " + f.file + ", which an upgrade replaced"
		switch {
		case f.unit == WatchUnit:
			if w.Run.Restart(key) {
				w.event(key, "restarted", why)
			}
		case f.child:
			// One of vgwd's children: vgwd starts it again.
			if err := w.Sys.Terminate(f.pid); err == nil {
				w.event(key, "restarted", why+"; vgwd starts it again")
			}
		default:
			w.act(key, "restart", why)
		}
		delete(w.stale, key)
	}
	w.save()
}

func (w *Watcher) event(what, did, why string) {
	e := Event{At: w.Now().UTC(), What: what, Did: did, Why: why}
	w.Log("%s %s: %s", what, did, why)
	w.status.Events = append(w.status.Events, e)
	if n := len(w.status.Events); n > MaxEvents {
		w.status.Events = w.status.Events[n-MaxEvents:]
	}
}

func (w *Watcher) problem(what, kind, text string) {
	k := what + "\x00" + kind
	if p, ok := w.problems[k]; ok && p.Text == text {
		return
	}
	if _, ok := w.problems[k]; !ok {
		w.Log("%s: %s", what, text)
	}
	w.problems[k] = Problem{What: what, Text: text, Since: w.Now().UTC()}
}

func (w *Watcher) clear(what, kind string) { delete(w.problems, what+"\x00"+kind) }

func (w *Watcher) clearAll(what string) {
	for k := range w.problems {
		if strings.HasPrefix(k, what+"\x00") {
			delete(w.problems, k)
		}
	}
}

// Status is what the watch has seen and done.
func (w *Watcher) Status() Status {
	w.init()
	s := w.status
	s.Problems = nil
	for _, p := range w.problems {
		s.Problems = append(s.Problems, p)
	}
	sort.Slice(s.Problems, func(i, j int) bool {
		if s.Problems[i].What != s.Problems[j].What {
			return s.Problems[i].What < s.Problems[j].What
		}
		return s.Problems[i].Text < s.Problems[j].Text
	})
	s.Updated = w.Now().UTC()
	return s
}

func (w *Watcher) save() {
	b, err := json.Marshal(w.Status())
	if err != nil {
		return
	}
	if err := writeFile(filepath.Join(w.Root, StatusFile), b); err != nil {
		w.Log("status: %v", err)
	}
}
