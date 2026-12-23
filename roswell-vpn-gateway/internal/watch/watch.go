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

// System is what the watchdog asks of the operating system.
type System interface {
	// State is systemctl is-active's word for the service: active,
	// inactive, failed, activating, ...
	State(unit string) string
	// Systemctl runs systemctl with a verb (start, restart) on a service.
	Systemctl(verb, unit string) error
	// Probe asks a service whether it answers, and waits for the answer
	// no longer than wait; busy means it answered that it is in the
	// middle of something long.
	Probe(s Service, wait time.Duration) (busy bool, err error)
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

// The services the watchdog knows by name.
const (
	VgwdUnit  = "roswell-vgwd.service"
	WatchUnit = "roswell-watchdog.service"
)

// CheckEvery is how often vgw-watchdog checks the critical services.
const CheckEvery = 15 * time.Second

// ProbeTimeout is how long a first question to an IKE daemon waits for
// its answer.
const ProbeTimeout = 10 * time.Second

// ProbeWait is how long a first question to a service waits for its
// answer: an IKE daemon's statistics ProbeTimeout, vgwd's ping twice that,
// as vgwd itself waits up to 10 seconds for its lock before it answers
// that it is busy (a commit), so that a vgwd that is only busy says so.
func ProbeWait(s Service) time.Duration {
	if s.Probe == ProbeVgwd {
		return 2 * ProbeTimeout
	}
	return ProbeTimeout
}

// Limits.
const (
	// NoAnswerFor: a service that has answered no question since the
	// first one it did not answer, asked this long ago, no longer
	// answers, and is restarted. Counted by the clock, not by checks
	// (D332). The question after the first unanswered one waits until
	// this limit, and never less than a first question (ProbeWait), so
	// that a service that does not answer at all is restarted at the
	// limit, not at the end of the first question that ends after it
	// (D335: vgwd's questions wait 20 seconds, and a frozen vgwd was
	// restarted after 60). A service that is still starting is not asked
	// (vgwd says when it answers, Type=notify).
	NoAnswerFor = 45 * time.Second
	// BusyFor: vgwd that has answered that it is busy for this long is
	// hung. No commit takes so long.
	BusyFor = 10 * time.Minute
	// DownFor: a service found not running at a check, and still at a
	// check this long after, is started: 15 to 30 seconds after it
	// stopped, so that one vgwd is restarting is left to it. Counted by
	// the clock (D335): a check that comes at once after a long one no
	// longer counts as the second of two.
	DownFor = 15 * time.Second
	// MaxActions on one service in RestartWindow; then it is left to an
	// admin, as restarting it again would not help.
	MaxActions    = 3
	RestartWindow = time.Hour
	// ScanEvery is how often vgw-watchdog looks at what dpkg is doing (D340):
	// how soon it knows that an upgrade is over.
	ScanEvery = 5 * time.Second
	// FullScanEvery: with no upgrade just over, the processes are looked
	// at for replaced files this often.
	FullScanEvery = time.Minute
	// Settle: an upgrade is over when dpkg's locks have been free, every
	// package installed or removed and its status file unchanged, for
	// this long (D340). The packages' own scripts restart what they
	// replace before dpkg lets go; this leaves time for what they started
	// to finish. The processes that still run replaced files are then
	// restarted at once: 15 to 25 seconds after the upgrade, once.
	Settle = 15 * time.Second
	// StaleWait: a replaced file in use that no upgrade the watchdog saw end
	// explains (replaced by other means, or before the watchdog started)
	// must stay in use this long before the process is restarted.
	StaleWait = 2 * time.Minute
	// StaleAgain: after a restart for replaced files, the same service is
	// not restarted again for files the restart did not cure for this
	// long (a restart that does not help is not repeated in a loop). A
	// new upgrade that replaced the files again since is acted on at once
	// (D340), within MaxActions.
	StaleAgain = 30 * time.Minute
	// UpgradeRecent: a watchdog whose first look at dpkg finds its status
	// file written less than this long before takes that dpkg run as an
	// upgrade it saw (D350), as if it had seen dpkg at work at that look:
	// what runs replaced files is restarted Settle later, not StaleWait.
	// The product's own upgrade restarts the watchdog while dpkg is still
	// at work, and its first look, ScanEvery later, can find dpkg already
	// done (on the cluster: FRR, upgraded in the same run, was restarted
	// 127 and 133 seconds after dpkg ended, not 15 to 25). Ten minutes also
	// covers a watchdog that systemd or an admin restarts in the minutes
	// after an upgrade, which has not seen it either; longer would take a
	// file replaced by other means long after an upgrade for that
	// upgrade's. Its cost is small either way: Settle instead of StaleWait.
	UpgradeRecent = 10 * time.Minute
	// HalfDoneFor: packages left half installed with dpkg's locks free
	// for this long are said to an admin; until they are configured the
	// watch restarts nothing for replaced files.
	HalfDoneFor = 2 * time.Minute
)

// Watcher is the watchdog.
type Watcher struct {
	Root string // the file system's root: "/" or a test's
	Sys  System
	Run  Runner
	Now  func() time.Time
	Log  func(format string, a ...any)
	// Self is the watchdog's own process, which it never restarts.
	Self int

	units     map[string]*unitState
	stale     map[string]time.Time    // a service or daemon running replaced files, since
	staleDone map[string]staleRestart // its last restart for them
	// procs: what each watched process runs, recorded when first seen
	// (D340), in memory only; hasher keeps the hashes of the files.
	procs  map[int]*ProcRecord
	hasher Hasher
	// lastPkg: when dpkg was last seen at work (a lock held, a package
	// half installed, its status file written); dpkg as read then.
	lastPkg  time.Time
	dpkg     Dpkg
	dpkgRead bool
	// halfSince: since when packages are half installed with dpkg's
	// locks free. lastFull: the last look at every process.
	halfSince, lastFull time.Time
	status              Status
	problems            map[string]Problem
	daemonKeys          map[string]string
}

type unitState struct {
	// failSince and busySince: when the first question was asked that
	// the service did not answer, or answered that it was busy; zero
	// while it answers. downSince: when a check first found it not
	// running; zero while it runs.
	failSince, busySince, downSince time.Time
	actions                         []time.Time
}

// downFor says whether a service found not running now was found so at a
// check DownFor ago or more, and keeps when it was first found so.
func (w *Watcher) downFor(u *unitState) bool {
	now := w.Now()
	if u.downSince.IsZero() {
		u.downSince = now
	}
	if now.Sub(u.downSince) < DownFor {
		return false
	}
	u.downSince = time.Time{}
	return true
}

// seconds is a duration as the watchdog says it: whole seconds.
func seconds(d time.Duration) int { return int(d.Round(time.Second) / time.Second) }

func (w *Watcher) init() {
	if w.units == nil {
		w.units = map[string]*unitState{}
		w.stale = map[string]time.Time{}
		w.staleDone = map[string]staleRestart{}
		w.procs = map[int]*ProcRecord{}
		w.problems = map[string]Problem{}
		w.daemonKeys = map[string]string{}
		// What an earlier run did stays on the list: the watchdog is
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
			u.downSince = time.Time{}
			w.clear(s.Unit, "down")
			if s.Probe == "" {
				continue
			}
			asked := w.Now()
			wait := ProbeWait(s)
			if !u.failSince.IsZero() {
				// It missed an answer: this question waits until the
				// limit, so that it is restarted then (D335).
				wait = max(wait, u.failSince.Add(NoAnswerFor).Sub(asked))
			}
			busy, err := w.Sys.Probe(s, wait)
			switch {
			case err != nil:
				u.busySince = time.Time{}
				if u.failSince.IsZero() {
					u.failSince = asked
				}
				if waited := w.Now().Sub(u.failSince); waited >= NoAnswerFor {
					w.act(s.Unit, "restart", fmt.Sprintf("it did not answer for %d seconds (%v)", seconds(waited), err))
					u.failSince = time.Time{}
				}
			case busy:
				u.failSince = time.Time{}
				if u.busySince.IsZero() {
					u.busySince = asked
				}
				if waited := w.Now().Sub(u.busySince); waited >= BusyFor {
					w.act(s.Unit, "restart", fmt.Sprintf("it said it was busy for %d minutes", int(waited/time.Minute)))
					u.busySince = time.Time{}
				}
			default:
				u.failSince, u.busySince = time.Time{}, time.Time{}
				w.clear(s.Unit, "limit")
			}
		case "activating", "deactivating", "reloading", "refreshing":
			// Starting, or stopping: systemd's own time limits apply.
			u.failSince, u.busySince = time.Time{}, time.Time{}
		case "failed":
			if w.downFor(u) {
				w.act(s.Unit, "start", "it failed")
			}
		default:
			// vgwd stopped by an admin is left stopped; a service vgwd
			// wants running is started again.
			if s.Unit == VgwdUnit {
				w.problem(s.Unit, "down", "vgwd is stopped. To start it, use: systemctl start "+VgwdUnit)
				continue
			}
			if w.downFor(u) {
				w.act(s.Unit, "start", "it was not running")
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

// limited says whether a service has been started or restarted MaxActions
// times in the last RestartWindow, and if so when it may be again.
func (w *Watcher) limited(unit string) (bool, time.Time) {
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
	if len(keep) < MaxActions {
		return false, time.Time{}
	}
	return true, keep[len(keep)-MaxActions].Add(RestartWindow)
}

// act starts or restarts a service, unless it was acted on too often. It
// says whether it asked systemd: false when the limit refused.
func (w *Watcher) act(unit, verb, why string) bool {
	if limited, _ := w.limited(unit); limited {
		w.problem(unit, "limit", fmt.Sprintf("%s %d times in the last hour. An admin must do the next action (%s). Last reason: %s", pastOf(verb), MaxActions, AdminRestart(unit), why))
		return false
	}
	u := w.units[unit]
	u.actions = append(u.actions, w.Now())
	if err := w.Sys.Systemctl(verb, unit); err != nil {
		w.problem(unit, "act", fmt.Sprintf("was not %s because of an error: %v", pastOf(verb), err))
		return true
	}
	w.clear(unit, "act")
	w.event(unit, pastOf(verb), why)
	return true
}

func pastOf(verb string) string {
	if verb == "start" {
		return "started"
	}
	return verb + "ed"
}

// staleRestart is the watchdog's last restart of a service or daemon for
// replaced files: when, the process it restarted, the file, and that
// file on disk then (inode and content), which is what the new process
// runs.
type staleRestart struct {
	at   time.Time
	pid  int
	file string
	ino  uint64
	hash string
}

// notCured says whether a process found running other content than the
// disk's after the watchdog restarted it for that is the restart not
// having helped: the same process, or one that does not run the file that
// was on disk at the restart (by content, or by inode when the content it
// runs is not known). Otherwise the file was replaced again since: a new
// upgrade (D340).
func (r staleRestart) notCured(pid int, f *RunFile) bool {
	if pid == r.pid {
		return true
	}
	if f.Path != r.file {
		return false
	}
	if f.Hash != "" && r.hash != "" {
		return f.Hash != r.hash
	}
	return f.Ino != r.ino
}

// procKey says what a process is to the watchdog: the service, minor
// daemon or child of vgwd it is, by which it is restarted; "" for none.
// vgwdMain is vgwd's own process, -1 when not asked.
func (w *Watcher) procKey(p Proc, units map[string]bool, daemonOf map[string]string, vgwdMain int) (key string, child bool) {
	switch {
	case p.PID == w.Self:
	case p.Unit == WatchUnit:
		key = daemonOf[p.Exe]
	case p.Unit == VgwdUnit && units[VgwdUnit] && vgwdMain >= 0 && p.PID != vgwdMain:
		key, child = filepath.Base(p.Exe), true
	case units[p.Unit]:
		key = p.Unit
	}
	return key, child
}

// record notes what each watched process runs when it is first seen
// (D340): at the watchdog's start, and for each process a restart
// starts. Done at every scan, also while dpkg is at work, so that a
// library is read while it is still the file the process runs. The
// records of processes that ended go.
func (w *Watcher) record(procs []Proc, units map[string]bool, daemonOf map[string]string) {
	alive := map[int]bool{}
	for _, p := range procs {
		if key, _ := w.procKey(p, units, daemonOf, -1); key == "" {
			continue
		}
		alive[p.PID] = true
		if w.procs[p.PID] == nil {
			w.procs[p.PID] = RecordProc(w.Root, p.PID, &w.hasher)
		}
	}
	for pid := range w.procs {
		if !alive[pid] {
			delete(w.procs, pid)
		}
	}
}

// AdminRestart is the command an admin restarts a service with, said
// where the watchdog leaves it to an admin: an IKE daemon by its Outside
// interface (vgw restart ike, D340), the others by systemd.
func AdminRestart(unit string) string {
	if out := IKEOutside(unit); out != "" {
		return "vgw restart ike " + out
	}
	return "systemctl restart " + unit
}

// IKEOutside is the Outside interface of an IKE daemon's service:
// "roswell-ike-VR-OUT-0001.service" gives OUT-0001; "" for another.
func IKEOutside(unit string) string {
	if !strings.HasPrefix(unit, "roswell-ike-") || !strings.HasSuffix(unit, ".service") {
		return ""
	}
	return strings.TrimPrefix(strings.TrimSuffix(strings.TrimPrefix(unit, "roswell-ike-"), ".service"), "VR-")
}

// hhmm is a time as the watchdog's messages say it.
func hhmm(t time.Time) string { return t.UTC().Format("15:04:05 UTC") }

// Scan restarts the processes that still run files an upgrade replaced,
// once the upgrade is over (D340). vgw-watchdog calls it every ScanEvery: it
// looks at dpkg each time, and at the processes once an upgrade has been
// over for Settle, and otherwise every FullScanEvery.
func (w *Watcher) Scan(want Want) {
	w.init()
	now := w.Now()
	units := map[string]bool{}
	for _, s := range w.watched(want) {
		units[s.Unit] = true
	}
	daemonOf := map[string]string{}
	for _, d := range want.Daemons {
		daemonOf[d.Argv[0]] = d.Name
	}
	procs := Procs(w.Root)
	w.record(procs, units, daemonOf)
	d := ReadDpkg(w.Root, w.dpkg)
	first := !w.dpkgRead
	wrote := w.dpkgRead && d.Stamp != w.dpkg.Stamp
	w.dpkg, w.dpkgRead = d, true
	if first && d.Recent(now) {
		// Started during a dpkg run or just after one (the product's
		// upgrade restarts the watchdog): an upgrade it saw (D350). What
		// it finds replaced is that upgrade's, restarted once the upgrade
		// has settled, not after StaleWait.
		w.lastPkg = now
	}
	if d.Busy || wrote || len(d.Unfinished) > 0 {
		// At work, or it just wrote its status: what runs replaced files
		// is looked at once it is over. Nothing is restarted while
		// programs and their libraries may not match.
		w.lastPkg = now
		clear(w.stale)
		if d.Busy || len(d.Unfinished) == 0 {
			w.halfSince = time.Time{}
			return
		}
		if w.halfSince.IsZero() {
			w.halfSince = now
		}
		if now.Sub(w.halfSince) >= HalfDoneFor {
			names := d.Unfinished
			if len(names) > 5 {
				names = append(names[:5:5], fmt.Sprintf("and %d more", len(d.Unfinished)-5))
			}
			w.problem("dpkg", "unfinished", "packages are not fully installed: "+strings.Join(names, ", ")+
				". Until they are fully installed, the watchdog does not restart services for files that an upgrade replaced. See dpkg --audit, and finish with dpkg --configure -a")
			w.save()
		}
		return
	}
	w.halfSince = time.Time{}
	if _, ok := w.problems["dpkg\x00unfinished"]; ok {
		w.clear("dpkg", "unfinished")
		w.save()
	}
	if !w.lastPkg.IsZero() && now.Sub(w.lastPkg) < Settle {
		return
	}
	// Once an upgrade has settled, and otherwise every FullScanEvery.
	settled := !w.lastPkg.IsZero() && w.lastFull.Before(w.lastPkg.Add(Settle))
	if !settled && !w.lastFull.IsZero() && now.Sub(w.lastFull) < FullScanEvery {
		return
	}
	w.lastFull = now
	// What runs other content than the disk holds now (D340): a service,
	// a minor daemon, or one of vgwd's own children (vgw-api, vgw-web,
	// vgw-cluster). A stat of each file first; a hash only of a file that
	// changed since the last look.
	type what struct {
		pid   int
		file  *RunFile
		unit  string
		child bool // one of vgwd's children
	}
	found := map[string]what{}
	vgwdMain := 0
	if units[VgwdUnit] {
		vgwdMain = w.Sys.MainPID(VgwdUnit)
	}
	for _, p := range procs {
		key, child := w.procKey(p, units, daemonOf, vgwdMain)
		rec := w.procs[p.PID]
		if key == "" || rec == nil {
			continue
		}
		if _, ok := found[key]; ok {
			continue
		}
		if file, differs := rec.Check(w.Root, &w.hasher); differs {
			found[key] = what{pid: p.PID, file: file, unit: p.Unit, child: child}
		}
	}
	for key := range w.stale {
		if _, ok := found[key]; !ok {
			delete(w.stale, key)
		}
	}
	for k, p := range w.problems {
		if _, ok := found[p.What]; !ok && strings.HasSuffix(k, "\x00stale") {
			delete(w.problems, k)
		}
	}
	for key, f := range found {
		since, ok := w.stale[key]
		if !ok {
			since = now
			w.stale[key] = now
		}
		// Found once an upgrade the watchdog saw is over: that upgrade's,
		// restarted at once. Otherwise after StaleWait.
		upgraded := !w.lastPkg.IsZero() && since.Sub(w.lastPkg) < StaleWait
		if !upgraded && now.Sub(since) < StaleWait {
			continue
		}
		why := "it ran " + f.file.Path + ", which an upgrade replaced"
		if r, ok := w.staleDone[key]; ok && now.Sub(r.at) < StaleAgain {
			if r.notCured(f.pid, f.file) {
				w.problem(key, "stale", fmt.Sprintf("still runs %s, which an upgrade replaced. The watchdog restarted it for this reason at %s, but the restart did not help. "+
					"An admin must do the next action (%s). The watchdog tries again after %s", f.file.Path, hhmm(r.at), remedy(key, f.unit, f.child), hhmm(r.at.Add(StaleAgain))))
				continue
			}
			why = fmt.Sprintf("it ran %s, which an upgrade replaced again after the watchdog restarted it at %s", f.file.Path, hhmm(r.at))
		}
		if !f.child && f.unit != WatchUnit {
			// A service its package's scripts, or an admin, are starting
			// or stopping is left to them this time.
			if st := w.Sys.State(key); st != "active" {
				continue
			}
			// A restart the limit refuses is not one (D348): it is said,
			// and done when the limit allows; nothing is recorded, so no
			// later look takes it for a restart that did not help.
			if limited, next := w.limited(key); limited {
				w.problem(key, "stale", fmt.Sprintf("runs %s, which an upgrade replaced, but it was not restarted: the watchdog started or restarted it %d times in the last hour, which is its limit. "+
					"The watchdog restarts it at %s, when the limit allows, if an admin does not restart it first (%s)", f.file.Path, MaxActions, hhmm(next), AdminRestart(key)))
				continue
			}
		}
		w.clear(key, "stale")
		done := false
		switch {
		case f.unit == WatchUnit:
			if done = w.Run.Restart(key); done {
				w.event(key, "restarted", why)
			}
		case f.child:
			// One of vgwd's children: vgwd starts it again.
			if done = w.Sys.Terminate(f.pid) == nil; done {
				w.event(key, "restarted", why+". vgwd starts it again")
			}
		default:
			done = w.act(key, "restart", why)
		}
		// Recorded only when it was done: a restart that did not happen
		// cannot have failed to help (D348).
		if done {
			w.staleDone[key] = staleRestart{at: now, pid: f.pid, file: f.file.Path, ino: f.file.Disk.Ino, hash: f.file.DiskHash}
		}
		delete(w.stale, key)
	}
	w.save()
}

// remedy is how an admin restarts what runs replaced files: a service by
// its command, a minor daemon with the watchdog, a child of vgwd with vgwd.
func remedy(key, unit string, child bool) string {
	switch {
	case unit == WatchUnit:
		return "systemctl restart " + WatchUnit
	case child:
		return "systemctl restart " + VgwdUnit
	}
	return AdminRestart(key)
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

// Status is what the watchdog has seen and done.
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
