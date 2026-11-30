// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package watch

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fakeSys struct {
	state   map[string]string
	probe   map[string]error
	busy    map[string]bool
	main    map[string]int
	enabled map[string]bool
	did     []string
	termed  []int
}

func (f *fakeSys) State(u string) string { return f.state[u] }
func (f *fakeSys) Systemctl(verb, u string) error {
	f.did = append(f.did, verb+" "+u)
	return nil
}
func (f *fakeSys) Probe(s Service) (bool, error) { return f.busy[s.Unit], f.probe[s.Unit] }
func (f *fakeSys) MainPID(u string) int          { return f.main[u] }
func (f *fakeSys) Terminate(pid int) error {
	f.termed = append(f.termed, pid)
	return nil
}
func (f *fakeSys) Enabled(u string) bool { return f.enabled[u] }

type fakeRun struct {
	keys      map[string]string
	stopped   []string
	restarted []string
}

func (r *fakeRun) EnsureFunc(name, key string, _ func() *exec.Cmd) bool {
	if r.keys[name] == key {
		return false
	}
	r.keys[name] = key
	return true
}
func (r *fakeRun) Stop(name string) { r.stopped = append(r.stopped, name); delete(r.keys, name) }
func (r *fakeRun) Restart(name string) bool {
	r.restarted = append(r.restarted, name)
	return true
}
func (r *fakeRun) Names() []string {
	var out []string
	for n := range r.keys {
		out = append(out, n)
	}
	return out
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func newWatcher(t *testing.T) (*Watcher, *fakeSys, *fakeRun, *clock) {
	sys := &fakeSys{state: map[string]string{}, probe: map[string]error{}, busy: map[string]bool{},
		main: map[string]int{}, enabled: map[string]bool{VgwdUnit: true}}
	run := &fakeRun{keys: map[string]string{}}
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	w := &Watcher{Root: t.TempDir(), Sys: sys, Run: run, Now: c.now, Self: 1}
	return w, sys, run, c
}

func joined(s []string) string { return strings.Join(s, "; ") }

// A service vgwd wants that is not running is started after two checks;
// vgwd stopped by an admin is left stopped, and only said; vgwd that
// systemd gave up on is started.
func TestCheckStartsWhatIsDown(t *testing.T) {
	w, sys, _, _ := newWatcher(t)
	want := Want{Services: []Service{{Unit: "keepalived.service"}}}
	sys.state["keepalived.service"] = "inactive"
	sys.state[VgwdUnit] = "inactive"
	w.Check(want)
	if len(sys.did) != 0 {
		t.Fatalf("acted at the first check: %v", sys.did)
	}
	w.Check(want)
	if joined(sys.did) != "start keepalived.service" {
		t.Fatalf("%v", sys.did)
	}
	if st := w.Status(); len(st.Problems) != 1 || st.Problems[0].What != VgwdUnit {
		t.Fatalf("%+v", st.Problems)
	}
	sys.state[VgwdUnit] = "failed"
	w.Check(want)
	w.Check(want)
	if !strings.Contains(joined(sys.did), "start "+VgwdUnit) {
		t.Fatalf("%v", sys.did)
	}
	// A machine not converted: vgwd is not watched at all.
	w2, sys2, _, _ := newWatcher(t)
	sys2.enabled[VgwdUnit] = false
	sys2.state[VgwdUnit] = "failed"
	w2.Check(Want{})
	w2.Check(Want{})
	if len(sys2.did) != 0 {
		t.Fatalf("%v", sys2.did)
	}
}

// One that does not answer three times is restarted; one restarted three
// times in an hour is left to an admin; an hour later it is restarted again.
func TestProbeAndLimit(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	unit := "roswell-ike-OUT-0001.service"
	want := Want{Services: []Service{{Unit: unit, Probe: ProbeIKE, Arg: "/run/roswell/ike/OUT-0001/charon.vici"}}}
	sys.state[unit], sys.state[VgwdUnit] = "active", "active"
	sys.probe[unit] = errors.New("connection refused")
	for i := 0; i < 3*FailedProbes; i++ {
		w.Check(want)
		c.add(15 * time.Second)
	}
	if n := strings.Count(joined(sys.did), "restart "+unit); n != 3 {
		t.Fatalf("%d restarts: %v", n, sys.did)
	}
	for i := 0; i < FailedProbes; i++ {
		w.Check(want)
	}
	if n := strings.Count(joined(sys.did), "restart "+unit); n != 3 {
		t.Fatalf("a fourth restart within the hour: %v", sys.did)
	}
	st := w.Status()
	if len(st.Problems) != 1 || !strings.Contains(st.Problems[0].Text, "left to an admin") {
		t.Fatalf("%+v", st.Problems)
	}
	if len(st.Events) != 3 || st.Events[0].Did != "restarted" || !strings.Contains(st.Events[0].Why, "did not answer") {
		t.Fatalf("%+v", st.Events)
	}
	c.add(RestartWindow)
	for i := 0; i < FailedProbes; i++ {
		w.Check(want)
	}
	if n := strings.Count(joined(sys.did), "restart "+unit); n != 4 {
		t.Fatalf("%v", sys.did)
	}
	// Answering again clears what was left to an admin.
	sys.probe[unit] = nil
	w.Check(want)
	if st := w.Status(); len(st.Problems) != 0 {
		t.Fatalf("%+v", st.Problems)
	}
	// The status is written for vgwd to read.
	if st, err := ReadStatus(w.Root); err != nil || len(st.Events) != 4 {
		t.Fatalf("%v %+v", err, st)
	}
}

// vgwd that says it is busy is not restarted until it has been for ten
// minutes.
func TestBusyVgwd(t *testing.T) {
	w, sys, _, _ := newWatcher(t)
	sys.state[VgwdUnit] = "active"
	sys.busy[VgwdUnit] = true
	for i := 0; i < BusyProbes-1; i++ {
		w.Check(Want{})
	}
	if len(sys.did) != 0 {
		t.Fatalf("%v", sys.did)
	}
	w.Check(Want{})
	if joined(sys.did) != "restart "+VgwdUnit {
		t.Fatalf("%v", sys.did)
	}
}

// proc makes a process in a test's /proc.
func proc(t *testing.T, root string, pid int, unit, exe, comm string, maps ...string) {
	t.Helper()
	dir := filepath.Join(root, "proc", strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cg := "0::/system.slice/" + unit + "/vrf/VR-OUT-01\n"
	if unit == "" {
		cg = "0::/user.slice/session-1.scope\n"
	}
	must(t, os.WriteFile(filepath.Join(dir, "cgroup"), []byte(cg), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "maps"), []byte(strings.Join(maps, "\n")+"\n"), 0o644))
	must(t, os.Symlink(exe, filepath.Join(dir, "exe")))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const (
	libOK      = "7f0000000000-7f0000001000 r-xp 00000000 fe:01 1234 /usr/lib/x86_64-linux-gnu/libc.so.6"
	libGone    = "7f0000002000-7f0000003000 r-xp 00000000 fe:01 1235 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"
	tmpGone    = "7f0000004000-7f0000005000 rw-s 00000000 00:01 77 /dev/shm/x (deleted)"
	execTmpGon = "7f0000006000-7f0000007000 r-xp 00000000 00:01 78 /tmp/jit (deleted)"
)

func TestProcsAndStale(t *testing.T) {
	root := t.TempDir()
	proc(t, root, 10, "roswell-ike-OUT-0001.service", "/usr/sbin/charon-systemd", "charon-systemd", libOK, libGone)
	proc(t, root, 11, "frr.service", "/usr/lib/frr/zebra (deleted)", "zebra", libOK)
	proc(t, root, 12, "keepalived.service", "/usr/sbin/keepalived", "keepalived", libOK, tmpGone, execTmpGon)
	ps := Procs(root)
	if len(ps) != 3 || ps[0].Unit != "roswell-ike-OUT-0001.service" || ps[1].Exe != "/usr/lib/frr/zebra" {
		t.Fatalf("%+v", ps)
	}
	if s, f := Stale(root, 10); !s || !strings.HasSuffix(f, "libssl.so.3") {
		t.Fatalf("%v %s", s, f)
	}
	if s, f := Stale(root, 11); !s || f != "/usr/lib/frr/zebra" {
		t.Fatalf("%v %s", s, f)
	}
	if s, f := Stale(root, 12); s {
		t.Fatalf("a deleted file outside the system's counted: %s", f)
	}
}

// Replaced files in use: nothing while packages are installed, nothing
// until StaleWait has passed, then one restart; again within StaleAgain
// is only said. vgwd's child is asked to end; a minor daemon is restarted
// by the watch itself.
func TestScan(t *testing.T) {
	w, sys, run, c := newWatcher(t)
	root := w.Root
	ike := "roswell-ike-OUT-0001.service"
	want := Want{
		Services: []Service{{Unit: ike, Probe: ProbeIKE}, {Unit: "frr.service"}},
		Daemons:  []Daemon{{Name: "snmpd", Argv: []string{"/usr/sbin/snmpd", "-f"}}},
	}
	sys.main[VgwdUnit] = 20
	proc(t, root, 10, ike, "/usr/sbin/charon-systemd", "charon-systemd", libGone)
	proc(t, root, 20, VgwdUnit, "/usr/sbin/vgwd", "vgwd", libOK)
	proc(t, root, 21, VgwdUnit, "/usr/sbin/vgw-web (deleted)", "vgw-web", libOK)
	proc(t, root, 30, WatchUnit, "/usr/sbin/snmpd", "snmpd", libGone)
	proc(t, root, 31, "", "/usr/bin/bash (deleted)", "bash", libOK) // not watched
	proc(t, root, 40, "", "/usr/bin/dpkg", "dpkg")
	w.Scan(want)
	if len(sys.did)+len(sys.termed)+len(run.restarted) != 0 {
		t.Fatalf("acted while dpkg runs")
	}
	must(t, os.RemoveAll(filepath.Join(root, "proc", "40")))
	c.add(time.Minute)
	w.Scan(want) // too soon after the install
	c.add(StaleWait)
	w.Scan(want) // first seen
	if len(sys.did)+len(sys.termed)+len(run.restarted) != 0 {
		t.Fatalf("acted at once: %v %v %v", sys.did, sys.termed, run.restarted)
	}
	c.add(StaleWait)
	w.Scan(want)
	if joined(sys.did) != "restart "+ike || len(sys.termed) != 1 || sys.termed[0] != 21 || joined(run.restarted) != "snmpd" {
		t.Fatalf("%v %v %v", sys.did, sys.termed, run.restarted)
	}
	// Still replaced after the restart: said, not restarted again.
	c.add(time.Minute)
	w.Scan(want)
	c.add(StaleWait)
	w.Scan(want)
	if len(sys.did) != 1 {
		t.Fatalf("%v", sys.did)
	}
	st := w.Status()
	var whats []string
	for _, p := range st.Problems {
		whats = append(whats, p.What)
	}
	if joined(whats) != ike+"; snmpd; vgw-web" {
		t.Fatalf("%v", whats)
	}
}

// The minor daemons: started, restarted when their settings change,
// stopped when no longer wanted.
func TestDaemons(t *testing.T) {
	w, _, run, _ := newWatcher(t)
	d := Daemon{Name: "lldpd", Argv: []string{"/usr/sbin/lldpd", "-d"}, Stamp: "a"}
	w.Daemons(Want{Daemons: []Daemon{d}})
	w.Daemons(Want{Daemons: []Daemon{d}})
	d.Stamp = "b"
	w.Daemons(Want{Daemons: []Daemon{d}})
	w.Daemons(Want{})
	var did []string
	for _, e := range w.Status().Events {
		did = append(did, e.What+" "+e.Did)
	}
	if joined(did) != "lldpd started; lldpd restarted; lldpd stopped" || joined(run.stopped) != "lldpd" {
		t.Fatalf("%v %v", did, run.stopped)
	}
}

// The events of an earlier run are kept by the next one; its problems are
// not, as the next check finds them again.
func TestEventsOutliveRestart(t *testing.T) {
	w, _, _, c := newWatcher(t)
	w.Daemons(Want{Daemons: []Daemon{{Name: "lldpd", Argv: []string{"/usr/sbin/lldpd"}}}})
	w.problem("x.service", "down", "it is down")
	w.save()
	again := &Watcher{Root: w.Root, Sys: w.Sys, Run: &fakeRun{keys: map[string]string{}}, Now: c.now, Self: 1}
	st := again.Status()
	if len(st.Events) != 1 || st.Events[0].What != "lldpd" || len(st.Problems) != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestUpdateWant(t *testing.T) {
	root := t.TempDir()
	ch, err := UpdateWant(root, func(w *Want) {
		w.SetDaemon(Daemon{Name: "snmpd", Argv: []string{"/usr/sbin/snmpd"}})
		w.SetService(Service{Unit: "frr.service"}, true)
		w.SetService(Service{Unit: "b.service"}, true)
	})
	if err != nil || !ch {
		t.Fatal(ch, err)
	}
	if ch, _ := UpdateWant(root, func(w *Want) { w.SetService(Service{Unit: "frr.service"}, true) }); ch {
		t.Fatal("the same again changed it")
	}
	if ch, _ := UpdateWant(root, func(w *Want) { w.SetDaemon(Daemon{Name: "snmpd"}); w.SetService(Service{Unit: "b.service"}, false) }); !ch {
		t.Fatal("no change")
	}
	got, err := ReadWant(root)
	if err != nil || len(got.Daemons) != 0 || len(got.Services) != 1 || got.Services[0].Unit != "frr.service" {
		t.Fatalf("%v %+v", err, got)
	}
	if fi, err := os.Stat(filepath.Join(root, WantFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", err, fi.Mode())
	}
}

func TestPrepareSNMPUsers(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, snmpPersist)
	must(t, os.MkdirAll(filepath.Dir(path), 0o700))
	must(t, os.WriteFile(path, []byte("setserialno 1\nusmUser 1 3 0x80 \"old\"\ncreateUser x SHA a\noldEngineID 0x80\n"), 0o600))
	must(t, prepareSNMPUsers(root))
	b, _ := os.ReadFile(path)
	if string(b) != "setserialno 1\noldEngineID 0x80\n" {
		t.Fatalf("%q", b)
	}
	if err := prepareSNMPUsers(t.TempDir()); err != nil {
		t.Fatal("no file is nothing to do:", err)
	}
}
