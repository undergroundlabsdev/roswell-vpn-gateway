// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package watch is the gateway's watchdog (D315): vgw-watchdog, a service of its
// own that systemd starts, runs the minor daemons (the SNMP and LLDP
// daemons) as its children, and watches the critical processes that
// systemd starts: vgwd, the IKE daemons, the routing daemon and the daemon
// of the cluster addresses. It restarts one that has stopped, one that no
// longer answers, and one that still runs program files an upgrade has
// replaced, and says what it did.
//
// vgwd says what is wanted in one file (Want); the watchdog says what it saw
// and did in another (Status).
package watch

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// The files, below the root of the file system.
const (
	Dir        = "/run/roswell/watch"
	WantFile   = Dir + "/want.json"
	StatusFile = Dir + "/status.json"
)

// Want is what vgwd wants kept running.
type Want struct {
	// Daemons are run by the watchdog itself, as its children.
	Daemons []Daemon `json:"daemons,omitempty"`
	// Services are systemd's; vgwd starts and stops them.
	Services []Service `json:"services,omitempty"`
}

// Daemon is a minor daemon the watchdog runs. A change of Argv or Stamp
// restarts it.
type Daemon struct {
	Name string   `json:"name"`
	Argv []string `json:"argv"`
	// Stamp changes when the daemon's settings do (a hash of its file).
	Stamp string `json:"stamp,omitempty"`
	// Prepare names what is done before each start: PrepareSNMPUsers.
	Prepare string `json:"prepare,omitempty"`
}

// Service is a systemd service vgwd has started.
type Service struct {
	Unit string `json:"unit"`
	// Probe says how to ask it whether it answers: ProbeIKE (Arg is its
	// control socket), ProbeVgwd, or none. The routing daemon has its own
	// watch for that, watchfrr, which restarts the part that hangs.
	Probe string `json:"probe,omitempty"`
	Arg   string `json:"arg,omitempty"`
}

// Probes.
const (
	ProbeIKE  = "ike"
	ProbeVgwd = "vgwd"
)

// PrepareSNMPUsers takes the users the SNMP daemon kept out of its own
// file before it starts: it reads them from the gateway's file at every
// start, and a user no longer configured must not stay (D244).
const PrepareSNMPUsers = "snmp-users"

var wantMu sync.Mutex

// ReadWant reads the file of what is wanted; none is nothing wanted.
func ReadWant(root string) (Want, error) {
	var w Want
	b, err := os.ReadFile(filepath.Join(root, WantFile))
	if errors.Is(err, fs.ErrNotExist) {
		return w, nil
	}
	if err != nil {
		return w, err
	}
	return w, json.Unmarshal(b, &w)
}

// UpdateWant changes the file of what is wanted, as vgwd does, and reports
// whether anything changed.
func UpdateWant(root string, change func(*Want)) (bool, error) {
	wantMu.Lock()
	defer wantMu.Unlock()
	w, err := ReadWant(root)
	if err != nil {
		w = Want{}
	}
	before, _ := json.Marshal(w)
	change(&w)
	sort.Slice(w.Daemons, func(i, j int) bool { return w.Daemons[i].Name < w.Daemons[j].Name })
	sort.Slice(w.Services, func(i, j int) bool { return w.Services[i].Unit < w.Services[j].Unit })
	after, _ := json.Marshal(w)
	if string(before) == string(after) && err == nil {
		return false, nil
	}
	return true, writeFile(filepath.Join(root, WantFile), after)
}

// SetDaemon wants the daemon run as given, or not at all when d.Argv is
// empty.
func (w *Want) SetDaemon(d Daemon) {
	out := w.Daemons[:0]
	for _, x := range w.Daemons {
		if x.Name != d.Name {
			out = append(out, x)
		}
	}
	if len(d.Argv) > 0 {
		out = append(out, d)
	}
	w.Daemons = out
}

// SetService wants the service watched, or no longer.
func (w *Want) SetService(s Service, on bool) {
	out := w.Services[:0]
	for _, x := range w.Services {
		if x.Unit != s.Unit {
			out = append(out, x)
		}
	}
	if on {
		out = append(out, s)
	}
	w.Services = out
}

// Status is what the watchdog saw and did.
type Status struct {
	Updated time.Time `json:"updated"`
	// Events are the last things it did, the newest last.
	Events []Event `json:"events,omitempty"`
	// Problems are what it found and could not put right.
	Problems []Problem `json:"problems,omitempty"`
}

// Event is one thing the watchdog did.
type Event struct {
	At   time.Time `json:"at"`
	What string    `json:"what"` // the service or daemon
	Did  string    `json:"did"`  // "restarted", "started"
	Why  string    `json:"why"`
}

// Problem is something the watchdog found and left to an admin.
type Problem struct {
	What  string    `json:"what"`
	Text  string    `json:"text"`
	Since time.Time `json:"since"`
}

// MaxEvents is how many events the status keeps.
const MaxEvents = 50

// ReadStatus reads the watchdog's status; none is an empty one.
func ReadStatus(root string) (Status, error) {
	var s Status
	b, err := os.ReadFile(filepath.Join(root, StatusFile))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

func writeFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
