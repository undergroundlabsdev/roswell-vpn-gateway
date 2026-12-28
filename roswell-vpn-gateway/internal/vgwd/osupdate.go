// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"context"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/engine"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/localzone"
	"roswell-vpn-gateway/internal/model"
	"roswell-vpn-gateway/internal/osupdate"
)

// Maintenance (D374): the updates of the operating system, installed when
// an admin asks or on the schedule of the configuration, and the restart
// and the shut down of the gateway.
//
// vgwd decides and records; it installs nothing itself. A run is written
// into the state directory (osupdate.Run, phase "started") and the service
// roswell-update.service is started: it runs "vgw-init update" outside
// vgwd's AppArmor profile and sandbox, as apt and dpkg run maintainer
// scripts. The schedule is vgwd's own clock, as for the backups (D320):
// the set time is in the configuration, and the order in a cluster needs
// what the other member says on the cluster channel, which vgwd holds.
//
// In a cluster the members take updates one after the other. Each member
// tells the other its last run at every visit (cluster.Info.Updates). The
// member with the lower UUID installs first at the set time; the other
// starts when the first says that it is back and its tunnels are up, and
// gives up after osupdate.FollowWait. The button installs on this member
// first, and the other follows the same way.

// powerDelay is the time between the answer and the restart or shut down,
// so that the answer reaches the browser.
const powerDelay = 3 * time.Second

// updateEvery is how often vgwd looks at the schedule and the run.
const updateEvery = 30 * time.Second

// updEnv is what the decisions use of the gateway; tests replace it.
type updEnv interface {
	stateDir() string
	boot() string
	// active reports whether the update service runs, and whether that is
	// known.
	active() (running, known bool)
	start() error
	// upTunnels names the VPN Connections that are up now.
	upTunnels() []string
	schedule() *config.UpdateSchedule
	// peer is the other member, whether this gateway is in a cluster, and
	// whether it installs first.
	peer() (p *osupdate.Peer, clustered, first bool)
	// recount counts the waiting updates again.
	recount()
	// failed sends the alert of a scheduled update that failed (D375):
	// run names the run, the same each time.
	failed(run, why string)
}

// osUpdates is vgwd's part: what it decides, and what the other member
// said.
type osUpdates struct {
	// mu: one look (tick) or one start of the button at a time. A look can
	// wait for vgwd's lock and the IKE daemon.
	mu sync.Mutex

	// nmu keeps wait and checking, apart from mu (D386): the cluster hello
	// reads wait at every visit, and must not wait for a look.
	nmu sync.Mutex
	// wait: why the schedule or the order waits now, in a sentence.
	wait string
	// checking: a refresh of the package lists that an admin asked for runs.
	checking bool

	pmu       sync.Mutex
	peerSaid  *osupdate.Member
	peerSeen  time.Time
	peerKnows bool
}

// superuserOrRoot: who may install updates, restart and shut down.
func superuserOrRoot(req control.Request) bool { return req.Root || req.Role == "superuser" }

// heard keeps what the other member said at a visit (askSeen).
func (u *osUpdates) heard(ok bool, m *osupdate.Member, now time.Time) {
	if !ok {
		return
	}
	u.pmu.Lock()
	u.peerSaid, u.peerSeen, u.peerKnows = m, now, m != nil
	u.pmu.Unlock()
}

// note says why the schedule or the order waits now.
func (u *osUpdates) note() string {
	u.nmu.Lock()
	defer u.nmu.Unlock()
	return u.wait
}

func (u *osUpdates) said() (*osupdate.Member, time.Time, bool) {
	u.pmu.Lock()
	defer u.pmu.Unlock()
	return u.peerSaid, u.peerSeen, u.peerKnows
}

// start asks the service for a run.
func (u *osUpdates) start(e updEnv, now time.Time, r *osupdate.Run) error {
	r.ID, r.Asked, r.Phase = now.UnixNano(), now.Unix(), osupdate.PhaseStarted
	r.Before = slices.Sorted(slices.Values(e.upTunnels()))
	if err := osupdate.SaveRun(e.stateDir(), r); err != nil {
		return fmt.Errorf("the update could not be recorded: %v", err)
	}
	if err := e.start(); err != nil {
		r.Phase, r.End, r.Error = osupdate.PhaseFailed, now.Unix(), err.Error()
		r.Logged = true
		if serr := osupdate.SaveRun(e.stateDir(), r); serr != nil {
			log.Printf("updates: the state of the update could not be recorded: %v", serr)
		}
		log.Printf("audit: %s: update of the operating system (%s): failed: %v", who(r), r.Kind, err)
		if r.Trigger == osupdate.TriggerSchedule {
			e.failed(runName(r), err.Error())
		}
		return err
	}
	log.Printf("audit: %s: update of the operating system (%s): started", who(r), r.Kind)
	return nil
}

// begin starts a run of the schedule or the order, and reports whether it
// is recorded: started, or failed to start with its failure recorded and
// told. A run that could not be recorded did not start: the set time or
// the other member's run is not used up, and the next look tries again
// (D386).
func (u *osUpdates) begin(e updEnv, now time.Time, r *osupdate.Run) bool {
	err := u.start(e, now, r)
	if err != nil && r.Phase != osupdate.PhaseFailed {
		log.Printf("updates: the update did not start: %v. The gateway tries again in %s", err, updateEvery)
		return false
	}
	return true
}

// saveOrder keeps what this member decided. When it cannot (a full disk),
// the last run still tells the decision of its set time or of the run it
// followed, so nothing starts two times (D386).
func saveOrder(dir string, o osupdate.Order) {
	if err := osupdate.SaveOrder(dir, o); err != nil {
		log.Printf("updates: what the schedule decided could not be recorded: %v", err)
	}
}

// runName names a run for its alert: when it was asked, which stays the
// same each time it is told.
func runName(r *osupdate.Run) string { return time.Unix(r.Asked, 0).Format(time.RFC3339) }

func who(r *osupdate.Run) string {
	switch r.Trigger {
	case osupdate.TriggerSchedule:
		return "the schedule"
	case osupdate.TriggerFollow:
		return "the update of " + r.After
	}
	return r.By
}

// install is the button and "vgw update": all waiting updates, now.
func (u *osUpdates) install(e updEnv, now time.Time, by string) (*osupdate.Run, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	own, err := osupdate.LoadRun(e.stateDir())
	if err != nil {
		return nil, err
	}
	p, clustered, _ := e.peer()
	if err := osupdate.CanStart(now, own, p); err != nil {
		return nil, err
	}
	r := &osupdate.Run{Trigger: osupdate.TriggerManual, Kind: osupdate.KindAll, By: by, Follow: clustered && p != nil && p.Knows}
	if err := u.start(e, now, r); err != nil {
		return r, err
	}
	return r, nil
}

// tick looks at the run and the schedule: it settles a run that the
// service ended or the restart interrupted, follows the tunnels back, and
// starts what the schedule and the order in the cluster say.
func (u *osUpdates) tick(e updEnv, now time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	dir := e.stateDir()
	r, err := osupdate.LoadRun(dir)
	if err != nil {
		log.Printf("updates: %v", err)
		return
	}
	if r.Active() {
		phase := r.Phase
		running, known := e.active()
		if !known {
			// D386: not known is not stopped. A restart (another boot) is
			// still seen.
			running = true
		}
		if r.Settle(now, e.boot(), running) {
			// The service may have written its end meanwhile: that wins.
			if again, _ := osupdate.LoadRun(dir); again != nil && again.Phase != phase {
				r = again
			} else if err := osupdate.SaveRun(dir, r); err != nil {
				log.Printf("updates: the state of the update could not be recorded: %v", err)
			}
		}
	}
	if r != nil && (r.Phase == osupdate.PhaseDone || r.Phase == osupdate.PhaseFailed) {
		changed := false
		if !r.Logged {
			r.Logged, changed = true, true
			if r.Phase == osupdate.PhaseFailed {
				log.Printf("audit: %s: update of the operating system (%s): failed: %s", who(r), r.Kind, r.Error)
				if r.Trigger == osupdate.TriggerSchedule {
					e.failed(runName(r), r.Error)
				}
			} else {
				log.Printf("audit: %s: update of the operating system (%s): done, %d package(s) installed", who(r), r.Kind, len(r.Installed))
			}
			e.recount()
		}
		up := map[string]bool{}
		if r.Phase == osupdate.PhaseDone && r.TunnelsUp == 0 && !r.GaveUp {
			for _, n := range e.upTunnels() {
				up[n] = true
			}
		}
		if r.TunnelsBack(now, up) {
			changed = true
			switch {
			case r.Back():
				log.Print("updates: the gateway is back after its update, and its tunnels are up")
			case r.GaveUp:
				log.Printf("updates: after the update, these VPN Connections are not up: %v", r.Down)
			}
		}
		if changed {
			if err := osupdate.SaveRun(dir, r); err != nil {
				log.Printf("updates: the state of the update could not be recorded: %v", err)
			}
		}
	}

	p, clustered, first := e.peer()
	order := osupdate.LoadOrder(dir)
	wait := ""
	if clustered {
		d := osupdate.Follow(now, p, order, r)
		switch d.Action {
		case osupdate.Start:
			nr := &osupdate.Run{Trigger: osupdate.TriggerFollow, Kind: osupdate.KindAll, After: d.After, Followed: d.Followed}
			if u.begin(e, now, nr) {
				r = nr
				order.Followed, order.FollowNote = d.Followed, d.Note
				saveOrder(dir, order)
			}
		case osupdate.Skip:
			order.Followed, order.FollowNote = d.Followed, d.Note
			saveOrder(dir, order)
			if d.Note != "" {
				log.Printf("updates: %s", d.Note)
			}
		case osupdate.Wait:
			wait = d.Note
		}
	}
	sched := e.schedule()
	d := osupdate.Scheduled(osupdate.Input{Now: now, Schedule: sched, Order: order, Own: r, Clustered: clustered, First: first, Peer: p})
	switch d.Action {
	case osupdate.Start:
		nr := &osupdate.Run{Trigger: osupdate.TriggerSchedule, Kind: sched.InstallOf(), Slot: d.Slot, After: d.After,
			Restart: sched.RestartWhenNecessary(), WindowEnd: time.Unix(d.Slot, 0).Add(osupdate.Window).Unix()}
		if u.begin(e, now, nr) {
			order.Slot, order.SlotNote = d.Slot, d.Note
			if order.SlotNote == "" {
				order.SlotNote = "Started at the set time."
			}
			saveOrder(dir, order)
		}
	case osupdate.Skip:
		order.Slot, order.SlotNote = d.Slot, d.Note
		saveOrder(dir, order)
		log.Printf("updates: %s", d.Note)
	case osupdate.Wait:
		if wait == "" {
			wait = d.Note
		}
	}
	u.nmu.Lock()
	u.wait = wait
	u.nmu.Unlock()
}

// status is what the Updates tab and "vgw show updates" show of the runs,
// the schedule and the order; the counts are added by the caller.
func (u *osUpdates) status(e updEnv, now time.Time) control.Updates {
	u.nmu.Lock()
	wait, checking := u.wait, u.checking
	u.nmu.Unlock()
	out := control.Updates{Checking: checking, Note: wait}
	out.Run, _ = osupdate.LoadRun(e.stateDir())
	order := osupdate.LoadOrder(e.stateDir())
	if out.Note == "" {
		// The latest of what the schedule and the order did.
		out.Note = order.SlotNote
		if order.FollowNote != "" && order.Followed/int64(time.Second) > order.Slot {
			out.Note = order.FollowNote
		}
	}
	if sched := e.schedule(); sched.On() {
		if s, ok := osupdate.Slot(sched, now); ok {
			if sched.Schedule == config.BackupWeekly {
				s = s.AddDate(0, 0, 7)
			} else {
				s = s.AddDate(0, 0, 1)
			}
			out.Next = s.Unix()
		}
	}
	p, clustered, first := e.peer()
	if clustered && p != nil {
		if first {
			out.Order = "This gateway installs updates first. " + p.Name + " installs its updates when this gateway is back and its tunnels are up."
		} else {
			out.Order = p.Name + " installs updates first. This gateway installs its updates when " + p.Name + " is back and its tunnels are up."
		}
		m, seen, _ := u.said()
		pu := &control.PeerUpdates{Name: p.Name, Member: m}
		if !seen.IsZero() {
			pu.Seen = seen.Unix()
		}
		out.Peer = pu
	}
	return out
}

// daemonUpd is the gateway itself.
type daemonUpd struct{ d *daemon }

func (e daemonUpd) stateDir() string       { return e.d.lx.StateDir }
func (e daemonUpd) boot() string           { return e.d.lx.BootID() }
func (e daemonUpd) start() error           { return e.d.lx.StartUpdate(e.d.ctx) }
func (e daemonUpd) recount()               { go e.d.updates.check(e.d, false) }
func (e daemonUpd) failed(run, why string) { e.d.alertUpdateFailed(run, why) }

func (e daemonUpd) active() (bool, bool) {
	on, err := e.d.lx.UpdateActive(e.d.ctx)
	if err != nil {
		log.Printf("updates: %v", err)
		return false, false
	}
	return on, true
}

func (e daemonUpd) upTunnels() []string {
	e.d.mu.Lock()
	defer e.d.mu.Unlock()
	c, err := e.d.store.Running()
	if err != nil {
		return nil
	}
	return countedTunnels(c, e.d.eng.Tunnels(e.d.ctx, c))
}

// countedTunnels names the VPN Connections that are up and that this member
// brings up again by itself after an update: what "back with its tunnels
// up" waits for (D386). Not a Failover VPN Connection: it is on the member
// that holds the cluster addresses, and after a restart of this member that
// is the other member (with no Preferred Member it keeps them; here the VPN
// Connection is "standby"). Not one that starts on demand: it is down until
// traffic goes through it. Neither comes up here by itself, so a run that
// waited for them would never be back, and the other member would never
// install its updates. They are left out, and not counted as up on either
// member: the cluster channel does not carry the other member's tunnels.
func countedTunnels(c *config.Config, ts []engine.TunnelStatus) []string {
	own := map[string]bool{}
	for i := range c.VPNConnections {
		v := c.Resolved(&c.VPNConnections[i])
		own[v.Name] = !c.Failover(v) && v.Negotiation != model.NegOnDemand
	}
	var up []string
	for _, t := range ts {
		if t.State == engine.StateUp && own[t.Name] {
			up = append(up, t.Name)
		}
	}
	return up
}

func (e daemonUpd) schedule() *config.UpdateSchedule {
	e.d.mu.Lock()
	defer e.d.mu.Unlock()
	c, err := e.d.store.Running()
	if err != nil {
		return nil
	}
	return c.Updates
}

func (e daemonUpd) peer() (*osupdate.Peer, bool, bool) {
	st, err := cluster.LoadState(e.d.lx.StateDir)
	if err != nil || st.Mode != cluster.ModeClustered || st.Peer == nil {
		return nil, false, false
	}
	first := false
	if id, err := identity.Load(e.d.lx.StateDir); err == nil {
		first = id.UUID < st.Peer.UUID
	}
	m, seen, knows := e.d.osup.said()
	p := &osupdate.Peer{Name: st.Peer.Name, Seen: seen, Knows: knows}
	if m != nil {
		p.Run = m.Run
	}
	return p, true, first
}

// updateLoop looks at the run and the schedule every 30 seconds.
func (d *daemon) updateLoop() {
	e := daemonUpd{d}
	d.osup.tick(e, localzone.Now())
	t := time.NewTicker(updateEvery)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-t.C:
		}
		d.osup.tick(e, localzone.Now())
	}
}

// updateRuns reports whether an update runs now: vgwd then refreshes no
// package lists, as the service does.
func (d *daemon) updateRuns() bool {
	r, _ := osupdate.LoadRun(d.lx.StateDir)
	return r.Active()
}

// updatesInfo is the whole of the updates: the counts and the runs.
func (d *daemon) updatesInfo() *control.Updates {
	st := d.osup.status(daemonUpd{d}, localzone.Now())
	if c := d.updates.get(); c != nil {
		st.Checked, st.Total, st.Security, st.Packages, st.Reboot, st.Problem = c.Checked, c.Total, c.Security, c.Packages, c.Reboot, c.Problem
	}
	return &st
}

// updatesMember is what this member tells the other at each visit.
func (d *daemon) updatesMember() *osupdate.Member {
	m := &osupdate.Member{}
	if c := d.updates.get(); c != nil {
		m.Waiting, m.Security, m.Restart, m.Checked = c.Total, c.Security, c.Reboot, c.Checked
	}
	if r, _ := osupdate.LoadRun(d.lx.StateDir); r != nil {
		// At every visit: what the order needs, not the lists.
		r.Output, r.Installed = nil, nil
		m.Run = r
	}
	m.Note = d.osup.note()
	return m
}

// updatesOverview adds the last run to the counts of the Overview.
func (d *daemon) updatesOverview() *control.Updates {
	u := d.updates.get()
	if u == nil {
		return nil
	}
	if r, _ := osupdate.LoadRun(d.lx.StateDir); r != nil {
		r.Output = nil
		u.Run = r
	}
	return u
}

// opUpdates answers OpUpdates, without vgwd's lock.
func (d *daemon) opUpdates(req control.Request) control.Response {
	e := daemonUpd{d}
	switch req.Sub {
	case "", "status":
		return control.Response{OK: true, Updates: d.updatesInfo()}
	case "check":
		if d.updateRuns() {
			return fail("the gateway installs updates now. It refreshes the package lists itself")
		}
		d.osup.nmu.Lock()
		busy := d.osup.checking
		d.osup.checking = true
		d.osup.nmu.Unlock()
		if !busy {
			log.Print(auditLine(req, "refresh the package lists: started"))
			go func() {
				d.updates.check(d, true)
				d.osup.nmu.Lock()
				d.osup.checking = false
				d.osup.nmu.Unlock()
			}()
		}
		return control.Response{OK: true, Text: "The gateway refreshes the package lists now. This can take a few minutes.", Updates: d.updatesInfo()}
	case "install":
		if !superuserOrRoot(req) {
			return fail("only a superuser can install updates")
		}
		_, err := d.osup.install(e, localzone.Now(), committer(req))
		log.Print(auditLine(req, "install the updates of the operating system: "+auditOutcome(errResp(err))))
		if err != nil {
			return fail("%v", err)
		}
		return control.Response{OK: true, Updates: d.updatesInfo()}
	}
	return fail("unknown updates operation %q", req.Sub)
}

// opPower restarts or shuts down the gateway, a few seconds after the
// answer. Not while an update runs: apt would stop half way.
func (d *daemon) opPower(req control.Request) control.Response {
	what := map[string]string{"restart": "restart the gateway", "shutdown": "shut down the gateway"}[req.Sub]
	if what == "" {
		return fail("unknown power operation %q", req.Sub)
	}
	if !superuserOrRoot(req) {
		return fail("only a superuser can %s", what)
	}
	if d.updateRuns() {
		log.Print(auditLine(req, what+": refused: an update runs"))
		return fail("the gateway installs updates now. Wait until the update is done")
	}
	log.Print(auditLine(req, what+": in "+powerDelay.String()))
	action := req.Sub
	time.AfterFunc(powerDelay, func() {
		if err := d.lx.Power(context.Background(), action); err != nil {
			log.Printf("%s: %v", what, err)
		}
	})
	if action == "restart" {
		return control.Response{OK: true, Text: "The gateway restarts in a few seconds."}
	}
	return control.Response{OK: true, Text: "The gateway shuts down in a few seconds."}
}
