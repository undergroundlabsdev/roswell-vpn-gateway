// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package osupdate installs the updates of the operating system (D374):
// when an admin asks, or on the schedule of the configuration, and in a
// cluster on one member after the other.
//
// vgwd decides when, and writes what to do into the state of the run
// (run.json, phase "started"). The service roswell-update.service runs
// "vgw-init update", which does it: apt and dpkg run maintainer scripts and
// need wide rights, so the work is outside vgwd's AppArmor profile and
// sandbox, as Debian's apt-daily-upgrade.service is. The run's state is
// kept on disk: an upgrade of the product restarts vgwd in the middle of
// it, and a restart of the machine comes after it.
package osupdate

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"roswell-vpn-gateway/internal/safefile"
)

// The files, in vgwd's state directory.
const (
	Dir       = "update"
	RunFile   = "run.json"
	OrderFile = "order.json"
	LogFile   = "output.log"
	lockFile  = "lock"
)

// Unit is the service that installs the updates.
const Unit = "roswell-update.service"

// SecurityPrefs is the directory of apt preferences that the package ships
// for a run of security updates only: Debian's security repository and the
// product's own repository at their usual priority, the installed versions
// kept, every other repository left out.
const SecurityPrefs = "/usr/share/roswell-vpn-gateway/apt-security"

// What a run installs.
const (
	KindSecurity = "security"
	KindAll      = "all"
)

// Who started a run.
const (
	TriggerManual   = "manual"   // an admin, with the button or "vgw update"
	TriggerSchedule = "schedule" // the schedule of the configuration
	TriggerFollow   = "follow"   // the other member's update, after it was back
)

// The phases of a run.
const (
	PhaseStarted    = "started"    // vgwd asked the service
	PhaseRunning    = "running"    // the service installs
	PhaseRestarting = "restarting" // the service restarts the gateway
	PhaseDone       = "done"
	PhaseFailed     = "failed"
)

// Times.
const (
	// Window is the update window: a scheduled update starts, and
	// restarts the gateway, only from the set time to this much after it.
	Window = 4 * time.Hour
	// FollowWait is how long the second member of a cluster waits for the
	// first to be back after its update.
	FollowWait = 2 * time.Hour
	// StartTimeout: a run that the service did not take up in this time
	// failed.
	StartTimeout = 2 * time.Minute
	// RestartTimeout: a restart that did not take place in this time did
	// not take place.
	RestartTimeout = 10 * time.Minute
	// Fresh is how old what the other member said can be and still count
	// for what it does now.
	Fresh = 2 * time.Minute
)

// Run is one run of the updates: what was asked, what the service did, and
// what vgwd saw after it.
type Run struct {
	ID      int64  `json:"id"`
	Trigger string `json:"trigger"`
	Kind    string `json:"kind"`
	By      string `json:"by,omitempty"`
	// Slot is the set time of a scheduled run, in Unix seconds.
	Slot int64 `json:"slot,omitempty"`
	// Restart: the run may restart the gateway, when necessary, before
	// WindowEnd.
	Restart   bool  `json:"restart,omitempty"`
	WindowEnd int64 `json:"window_end,omitempty"`
	// Follow: in a cluster, the other member installs its updates when
	// this one is back (the button). After: the member that this run
	// followed.
	Follow bool   `json:"follow,omitempty"`
	After  string `json:"after,omitempty"`
	// Followed is the ID of the other member's run that this run followed
	// (D386): with order.json not written (a full disk), it stops a second
	// run for the same run.
	Followed int64 `json:"followed,omitempty"`
	// Before are the VPN Connections that were up when the run was asked,
	// and that this member brings up again by itself (D386: no Failover
	// VPN Connection, none that starts on demand).
	Before []string `json:"before,omitempty"`

	Asked int64  `json:"asked"`
	Start int64  `json:"start,omitempty"`
	End   int64  `json:"end,omitempty"`
	Phase string `json:"phase"`
	Error string `json:"error,omitempty"`
	// Note says what else there is to know, in a sentence.
	Note string `json:"note,omitempty"`
	// Installed: "name old -> new", or "name (new) version".
	Installed []string `json:"installed,omitempty"`
	// Removed: the packages of old kernels that the run removed (D388).
	Removed []string `json:"removed,omitempty"`
	// Output: the last lines of apt's output.
	Output []string `json:"output,omitempty"`
	// RestartNecessary: after the run, a restart of the gateway is
	// necessary. Restarted: when the gateway was back from its restart.
	RestartNecessary bool  `json:"restart_necessary,omitempty"`
	Restarted        int64 `json:"restarted,omitempty"`
	// Boot is the boot of the machine the run ended in.
	Boot string `json:"boot,omitempty"`
	// TunnelsUp: when the VPN Connections of Before were all up again;
	// Down: those not up yet; GaveUp: vgwd stopped looking (FollowWait).
	TunnelsUp int64    `json:"tunnels_up,omitempty"`
	Down      []string `json:"down,omitempty"`
	GaveUp    bool     `json:"gave_up,omitempty"`
	// Logged: vgwd wrote the end of the run into the audit record.
	Logged bool `json:"logged,omitempty"`
}

// Active reports whether the run is not over: asked, installing, or
// restarting the gateway.
func (r *Run) Active() bool {
	return r != nil && (r.Phase == PhaseStarted || r.Phase == PhaseRunning || r.Phase == PhaseRestarting)
}

// Back reports whether the run is over with success and the VPN
// Connections that were up before are up again.
func (r *Run) Back() bool { return r != nil && r.Phase == PhaseDone && r.TunnelsUp != 0 }

// busy reports whether the member of the run is not there for its tunnels
// yet: it installs, restarts, or waits for its tunnels.
func (r *Run) busy() bool {
	return r.Active() || (r != nil && r.Phase == PhaseDone && r.TunnelsUp == 0 && !r.GaveUp)
}

// Settle puts right what a run says after the service ended or the machine
// restarted, as vgwd finds it: boot is the boot now, active whether the
// service runs. It reports whether it changed the run.
func (r *Run) Settle(now time.Time, boot string, active bool) bool {
	if r == nil {
		return false
	}
	switch r.Phase {
	case PhaseRestarting:
		if r.Boot != "" && boot != "" && boot != r.Boot {
			r.Phase, r.Restarted = PhaseDone, now.Unix()
			return true
		}
		if !active && now.Sub(time.Unix(r.End, 0)) >= RestartTimeout {
			r.Phase, r.Note = PhaseDone, "The gateway did not restart. Restart it."
			return true
		}
	case PhaseStarted:
		if !active && now.Sub(time.Unix(r.Asked, 0)) >= StartTimeout {
			r.Phase, r.End, r.Error = PhaseFailed, now.Unix(), "the update service did not start. Look at journalctl -u "+Unit
			return true
		}
	case PhaseRunning:
		if !active {
			r.Phase, r.End, r.Error = PhaseFailed, now.Unix(), "the update stopped before its end. Look at journalctl -u "+Unit
			return true
		}
	}
	return false
}

// TunnelsBack notes which VPN Connections of Before are up now. It reports
// whether it changed the run.
func (r *Run) TunnelsBack(now time.Time, up map[string]bool) bool {
	if r == nil || r.Phase != PhaseDone || r.TunnelsUp != 0 || r.GaveUp {
		return false
	}
	var down []string
	for _, n := range r.Before {
		if !up[n] {
			down = append(down, n)
		}
	}
	if len(down) == 0 {
		r.TunnelsUp, r.Down = now.Unix(), nil
		return true
	}
	changed := !slices.Equal(down, r.Down)
	r.Down = down
	if now.Sub(time.Unix(r.End, 0)) >= FollowWait {
		r.GaveUp = true
		return true
	}
	return changed
}

// Member is what a member tells the other about its updates, at each visit
// of the cluster channel. A member of a release before D374 tells none.
type Member struct {
	Waiting  int   `json:"waiting"`
	Security int   `json:"security"`
	Restart  bool  `json:"restart,omitempty"`
	Checked  int64 `json:"checked,omitempty"`
	// Run is its last run, without apt's output.
	Run *Run `json:"run,omitempty"`
	// Note: what its schedule or the order did last, in a sentence.
	Note string `json:"note,omitempty"`
}

// Order is what this member decided about the schedule and the other
// member's runs, so that it decides each once.
type Order struct {
	// Slot: the last set time this member decided on, and what it did.
	Slot     int64  `json:"slot,omitempty"`
	SlotNote string `json:"slot_note,omitempty"`
	// Followed: the other member's last run this member followed or did
	// not follow, and why not.
	Followed   int64  `json:"followed,omitempty"`
	FollowNote string `json:"follow_note,omitempty"`
}

func path(stateDir, name string) string { return filepath.Join(stateDir, Dir, name) }

// LoadRun reads the last run; nil when there was none.
func LoadRun(stateDir string) (*Run, error) {
	b, err := os.ReadFile(path(stateDir, RunFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r := &Run{}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, err
	}
	return r, nil
}

// SaveRun keeps it, for root alone.
func SaveRun(stateDir string, r *Run) error { return save(stateDir, RunFile, r) }

// LoadOrder reads what this member decided; none is a zero Order.
func LoadOrder(stateDir string) Order {
	var o Order
	if b, err := os.ReadFile(path(stateDir, OrderFile)); err == nil {
		_ = json.Unmarshal(b, &o)
	}
	return o
}

// SaveOrder keeps it.
func SaveOrder(stateDir string, o Order) error { return save(stateDir, OrderFile, o) }

func save(stateDir, name string, v any) error {
	if err := os.MkdirAll(filepath.Join(stateDir, Dir), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return safefile.Write(path(stateDir, name), append(b, '\n'), 0o600)
}
