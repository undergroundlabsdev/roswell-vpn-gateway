// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package watch

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type fakeSys struct {
	clock   *clock
	state   map[string]string
	probe   map[string]error
	busy    map[string]bool
	main    map[string]int
	enabled map[string]bool
	// takes is how long a service takes to answer, silentUntil when it
	// answers again: a question waits on the test's clock until the
	// answer or the end of its wait.
	takes       map[string]time.Duration
	silentUntil map[string]time.Time
	waits       map[string][]time.Duration // each question's wait
	did         []string
	at          []time.Time // when each of did was done
	termed      []int
	// onRestart is what a restart does to the test's processes.
	onRestart func(unit string)
}

func (f *fakeSys) State(u string) string { return f.state[u] }
func (f *fakeSys) Systemctl(verb, u string) error {
	f.did = append(f.did, verb+" "+u)
	f.at = append(f.at, f.clock.t)
	delete(f.silentUntil, u) // restarted, it answers again
	if f.onRestart != nil && verb == "restart" {
		f.onRestart(u)
	}
	return nil
}
func (f *fakeSys) Probe(s Service, wait time.Duration) (bool, error) {
	f.waits[s.Unit] = append(f.waits[s.Unit], wait)
	asked := f.clock.t
	answer := asked.Add(f.takes[s.Unit])
	if until := f.silentUntil[s.Unit]; until.After(answer) {
		answer = until
	}
	if answer.Sub(asked) >= wait {
		f.clock.t = asked.Add(wait)
		return false, errors.New("no answer from vgwd: i/o timeout")
	}
	f.clock.t = answer
	return f.busy[s.Unit], f.probe[s.Unit]
}
func (f *fakeSys) MainPID(u string) int { return f.main[u] }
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
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	sys := &fakeSys{clock: c, state: map[string]string{}, probe: map[string]error{}, busy: map[string]bool{},
		main: map[string]int{}, enabled: map[string]bool{VgwdUnit: true},
		takes: map[string]time.Duration{}, silentUntil: map[string]time.Time{}, waits: map[string][]time.Duration{}}
	run := &fakeRun{keys: map[string]string{}}
	w := &Watcher{Root: t.TempDir(), Sys: sys, Run: run, Now: c.now, Self: 1}
	return w, sys, run, c
}

func joined(s []string) string { return strings.Join(s, "; ") }

// A service vgwd wants that is not running is started when it was found
// so at a check DownFor ago; vgwd stopped by an admin is left stopped, and
// only said; vgwd that systemd gave up on is started.
func TestCheckStartsWhatIsDown(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	want := Want{Services: []Service{{Unit: "keepalived.service"}}}
	sys.state["keepalived.service"] = "inactive"
	sys.state[VgwdUnit] = "inactive"
	w.Check(want)
	if len(sys.did) != 0 {
		t.Fatalf("acted at the first check: %v", sys.did)
	}
	c.add(CheckEvery)
	w.Check(want)
	if joined(sys.did) != "start keepalived.service" {
		t.Fatalf("%v", sys.did)
	}
	if st := w.Status(); len(st.Problems) != 1 || st.Problems[0].What != VgwdUnit {
		t.Fatalf("%+v", st.Problems)
	}
	sys.state[VgwdUnit] = "failed"
	w.Check(want)
	c.add(CheckEvery)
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

// Two checks close together do not make a service that is not running
// one to start (D335): a check that comes at once after a long one (the
// ticker keeps one tick for it) used to count as the second of two.
func TestDownIsCountedByTheClock(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	unit := "frr.service"
	want := Want{Services: []Service{{Unit: unit}}}
	sys.state[VgwdUnit], sys.state[unit] = "active", "inactive"
	w.Check(want)
	c.add(time.Second)
	w.Check(want)
	c.add(DownFor - 2*time.Second)
	w.Check(want)
	if len(sys.did) != 0 {
		t.Fatalf("started %s after %s: %v", unit, DownFor-time.Second, sys.did)
	}
	c.add(time.Second)
	w.Check(want)
	if joined(sys.did) != "start "+unit {
		t.Fatalf("%v", sys.did)
	}
	// Running again in between starts the count again.
	sys.did = nil
	w.Check(want)
	c.add(DownFor - time.Second)
	sys.state[unit] = "active"
	w.Check(want)
	sys.state[unit] = "failed"
	c.add(time.Second)
	w.Check(want)
	if len(sys.did) != 0 {
		t.Fatalf("%v", sys.did)
	}
}

// checks makes n checks, CheckEvery apart, the clock moved after each.
func checks(w *Watcher, c *clock, want Want, n int) {
	for range n {
		w.Check(want)
		c.add(CheckEvery)
	}
}

// loop is vgw-watchdog's loop on the test's clock: a check at once, then one
// at each tick of a CheckEvery ticker. A tick that comes while a check
// runs is kept until it ends, one at most, as Go's ticker does (the lab's
// 60 seconds, D335, show it): a check that takes longer than the interval
// is followed by the next at once.
type loop struct {
	w           *Watcher
	c           *clock
	want        Want
	start, next time.Time
}

func newLoop(w *Watcher, c *clock, want Want) *loop {
	return &loop{w: w, c: c, want: want, start: c.t, next: c.t}
}

// until makes the checks that begin before t; the clock is then at t, or
// at the end of a check that ran past it.
func (l *loop) until(t time.Time) {
	for {
		at := l.next
		if l.c.t.After(at) {
			at = l.c.t // a tick came while the last check ran
		}
		if !at.Before(t) {
			break
		}
		l.c.t = at
		l.w.Check(l.want)
		l.next = l.start.Add((at.Sub(l.start)/CheckEvery + 1) * CheckEvery)
	}
	if l.c.t.Before(t) {
		l.c.t = t
	}
}

// A service that stops answering (frozen, as with kill -STOP in the lab,
// D335) is restarted NoAnswerFor after the first question it did not
// answer, to the second, whatever its questions wait: on 1.9.1 a vgwd
// stopped 0.9 seconds before a check was restarted 60.9 seconds later, as
// its questions wait 20 seconds and the restart came at the end of the
// first one that ended after 45. Counted from when it stopped, that is at
// least 45 seconds and less than 45 plus one interval.
func TestHungIsRestartedAtTheLimit(t *testing.T) {
	ike := "roswell-ike-OUT-0001.service"
	for _, tc := range []struct {
		name  string
		svc   Service
		after time.Duration // when it stops, after the check at 60 seconds
	}{
		{"vgwd, as in the lab", Service{Unit: VgwdUnit, Probe: ProbeVgwd}, CheckEvery - 900*time.Millisecond},
		{"vgwd, just after a check", Service{Unit: VgwdUnit, Probe: ProbeVgwd}, 7 * time.Second},
		{"IKE daemon", Service{Unit: ike, Probe: ProbeIKE, Arg: "/run/roswell/ike/OUT-0001/charon.vici"}, 7 * time.Second},
		{"IKE daemon, vgwd also hung", Service{Unit: ike, Probe: ProbeIKE, Arg: "/run/roswell/ike/OUT-0001/charon.vici"}, 7 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, sys, _, c := newWatcher(t)
			want := Want{}
			if tc.svc.Unit != VgwdUnit {
				want.Services = []Service{tc.svc}
			}
			sys.state[VgwdUnit], sys.state[ike] = "active", "active"
			start := c.t
			l := newLoop(w, c, want)
			l.until(start.Add(time.Minute + tc.after))
			stopped := c.t
			sys.silentUntil[tc.svc.Unit] = stopped.Add(time.Hour)
			if strings.Contains(tc.name, "vgwd also") {
				sys.silentUntil[VgwdUnit] = stopped.Add(time.Hour)
			}
			l.until(stopped.Add(3 * time.Minute))
			var at time.Time
			var why string
			for i, d := range sys.did {
				if d == "restart "+tc.svc.Unit {
					at = sys.at[i]
					for _, e := range w.Status().Events {
						if e.What == tc.svc.Unit {
							why = e.Why
							break
						}
					}
					break
				}
			}
			if at.IsZero() {
				t.Fatalf("not restarted: %v", sys.did)
			}
			// Counted from when it stopped: at least NoAnswerFor, and less
			// than one interval more; with vgwd hung too, its first
			// question comes after vgwd's, up to one question to vgwd
			// later.
			waited := at.Sub(stopped)
			most := NoAnswerFor + CheckEvery
			if strings.Contains(tc.name, "vgwd also") {
				most += ProbeWait(Service{Probe: ProbeVgwd})
			} else {
				// Alone, at the limit to the second: the first question
				// it did not answer was asked at the first check after
				// it stopped.
				first := start.Add((stopped.Sub(start)/CheckEvery + 1) * CheckEvery)
				if !at.Equal(first.Add(NoAnswerFor)) {
					t.Fatalf("restarted %s after it stopped, %s after the first question it did not answer", waited, at.Sub(first))
				}
			}
			if waited < NoAnswerFor || waited >= most {
				t.Fatalf("restarted %s after it stopped", waited)
			}
			// It says the seconds since that first question.
			if !strings.HasPrefix(why, "it did not answer for 45 seconds (") {
				t.Fatalf("%q", why)
			}
			// No question waited less than a first one does.
			for _, d := range sys.waits[tc.svc.Unit] {
				if d < ProbeWait(tc.svc) {
					t.Fatalf("a question waited %s: %v", d, sys.waits[tc.svc.Unit])
				}
			}
		})
	}
}

// The question to vgwd ends when its wait does: a frozen vgwd's socket
// still takes the connection (the kernel queues it), and nothing comes.
func TestVgwdQuestionEndsWithItsWait(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "vgwd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	wait := 300 * time.Millisecond
	began := time.Now()
	_, err = Linux{Socket: sock}.Probe(Service{Unit: VgwdUnit, Probe: ProbeVgwd}, wait)
	took := time.Since(began)
	if err == nil || took < wait || took > wait+time.Second {
		t.Fatalf("%v after %s", err, took)
	}
}

// A service that is slow but answers within its question's wait is never
// restarted, nor one that misses answers for less than NoAnswerFor from
// the first it missed; one that misses them a second longer is.
func TestSlowAnswersAreNotRestarts(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	sys.state[VgwdUnit] = "active"
	sys.takes[VgwdUnit] = ProbeWait(Service{Probe: ProbeVgwd}) - time.Second
	l := newLoop(w, c, Want{})
	l.until(c.t.Add(time.Hour))
	if len(sys.did) != 0 || len(w.Status().Problems) != 0 {
		t.Fatalf("%v %+v", sys.did, w.Status().Problems)
	}
	for _, tc := range []struct {
		silent  time.Duration // from the first question it does not answer
		restart bool
	}{{NoAnswerFor - time.Second, false}, {NoAnswerFor + time.Second, true}} {
		w, sys, _, c := newWatcher(t)
		sys.state[VgwdUnit] = "active"
		start := c.t
		l := newLoop(w, c, Want{})
		l.until(start.Add(61 * time.Second))
		first := start.Add(75 * time.Second)
		sys.silentUntil[VgwdUnit] = first.Add(tc.silent)
		l.until(start.Add(5 * time.Minute))
		if tc.restart != (len(sys.did) > 0) {
			t.Fatalf("silent for %s: %v", tc.silent, sys.did)
		}
		if tc.restart && !sys.at[0].Equal(first.Add(NoAnswerFor)) {
			t.Fatalf("restarted %s after the first question", sys.at[0].Sub(first))
		}
	}
}

// One whose questions fail at once and that does not answer for 45
// seconds (four checks: at 0, 15, 30 and 45 seconds) is restarted; one
// restarted three times in an hour is left to an admin; an hour later it
// is restarted again.
func TestProbeAndLimit(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	unit := "roswell-ike-OUT-0001.service"
	want := Want{Services: []Service{{Unit: unit, Probe: ProbeIKE, Arg: "/run/roswell/ike/OUT-0001/charon.vici"}}}
	sys.state[unit], sys.state[VgwdUnit] = "active", "active"
	sys.probe[unit] = errors.New("connection refused")
	per := int(NoAnswerFor/CheckEvery) + 1
	checks(w, c, want, 3*per)
	if n := strings.Count(joined(sys.did), "restart "+unit); n != 3 {
		t.Fatalf("%d restarts: %v", n, sys.did)
	}
	checks(w, c, want, per)
	if n := strings.Count(joined(sys.did), "restart "+unit); n != 3 {
		t.Fatalf("a fourth restart within the hour: %v", sys.did)
	}
	st := w.Status()
	if len(st.Problems) != 1 || !strings.Contains(st.Problems[0].Text, "An admin must do the next action") {
		t.Fatalf("%+v", st.Problems)
	}
	if len(st.Events) != 3 || st.Events[0].Did != "restarted" || !strings.Contains(st.Events[0].Why, "did not answer for 45 seconds") {
		t.Fatalf("%+v", st.Events)
	}
	c.add(RestartWindow)
	checks(w, c, want, per)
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

// The time the watchdog says it waited is the time it waited (D332): three
// failed checks 15 seconds apart were reported as 45 seconds after 30
// (found on gw3), and the restart came 15 seconds early.
func TestNoAnswerSaysTheTimeWaited(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	sys.state[VgwdUnit] = "active"
	sys.probe[VgwdUnit] = errors.New("dial unix /run/roswell/vgwd.sock: connect: no such file or directory")
	checks(w, c, Want{}, 3) // at 0, 15 and 30 seconds
	if len(sys.did) != 0 {
		t.Fatalf("restarted after 30 seconds: %v", sys.did)
	}
	w.Check(Want{}) // 45
	if joined(sys.did) != "restart "+VgwdUnit {
		t.Fatalf("%v", sys.did)
	}
	if ev := w.Status().Events; len(ev) != 1 || !strings.HasPrefix(ev[0].Why, "it did not answer for 45 seconds (") {
		t.Fatalf("%+v", ev)
	}
	// Checks that come late (a slow probe, a busy machine): the real time.
	c.add(time.Minute)
	w.Check(Want{})
	c.add(20 * time.Second)
	w.Check(Want{})
	c.add(32 * time.Second)
	w.Check(Want{})
	if ev := w.Status().Events; len(ev) != 2 || !strings.HasPrefix(ev[1].Why, "it did not answer for 52 seconds (") {
		t.Fatalf("%+v", ev)
	}
	// One answer starts the count again.
	sys.did, sys.at = nil, nil
	c.add(time.Minute)
	w.Check(Want{})
	c.add(30 * time.Second)
	sys.probe[VgwdUnit] = nil
	w.Check(Want{})
	sys.probe[VgwdUnit] = errors.New("no answer")
	c.add(30 * time.Second)
	w.Check(Want{})
	if len(sys.did) != 0 {
		t.Fatalf("restarted although it answered between: %v", sys.did)
	}
	// Questions that wait (a frozen vgwd, D335): 45 seconds, said and
	// done, where 1.9.1 restarted it after 60 and said so.
	sys.probe[VgwdUnit] = nil
	c.add(time.Minute)
	l := newLoop(w, c, Want{})
	l.until(c.t.Add(CheckEvery - time.Second))
	sys.silentUntil[VgwdUnit] = c.t.Add(time.Hour)
	first := c.t.Add(time.Second)
	l.until(first.Add(2 * time.Minute))
	if joined(sys.did) != "restart "+VgwdUnit || !sys.at[0].Equal(first.Add(NoAnswerFor)) {
		t.Fatalf("%v %v", sys.did, sys.at)
	}
	if ev := w.Status().Events; len(ev) != 3 || !strings.HasPrefix(ev[2].Why, "it did not answer for 45 seconds (") {
		t.Fatalf("%+v", ev)
	}
}

// vgwd that starts slowly (systemd says "activating" until vgwd says it
// answers, D332) is left alone however long it takes: systemd's own time
// limit ends a start that hangs. Once started, one that does not answer
// is restarted 45 seconds after the first question it did not answer.
func TestSlowStartIsLeftAlone(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	sys.state[VgwdUnit] = "activating"
	sys.probe[VgwdUnit] = errors.New("connection refused")
	checks(w, c, Want{}, 20) // 5 minutes
	if len(sys.did) != 0 {
		t.Fatalf("a starting vgwd was acted on: %v", sys.did)
	}
	// Started, and answering.
	sys.state[VgwdUnit] = "active"
	sys.probe[VgwdUnit] = nil
	checks(w, c, Want{}, 4)
	if len(sys.did) != 0 || len(w.Status().Problems) != 0 {
		t.Fatalf("%v %+v", sys.did, w.Status().Problems)
	}
	// Hung: no answer for 45 seconds from the next check's question.
	first := c.t
	sys.silentUntil[VgwdUnit] = first.Add(time.Hour)
	newLoop(w, c, Want{}).until(first.Add(2 * time.Minute))
	if joined(sys.did) != "restart "+VgwdUnit || !sys.at[0].Equal(first.Add(NoAnswerFor)) {
		t.Fatalf("%v %v", sys.did, sys.at)
	}
	// Starting again after the restart: left alone again.
	sys.did, sys.at = nil, nil
	sys.state[VgwdUnit] = "activating"
	sys.silentUntil[VgwdUnit] = c.t.Add(time.Hour)
	newLoop(w, c, Want{}).until(c.t.Add(5 * time.Minute))
	if len(sys.did) != 0 {
		t.Fatalf("a starting vgwd was acted on: %v", sys.did)
	}
}

// vgwd that says it is busy (a commit holds its lock: vgwd answers so
// after 10 seconds) is not restarted until it has been for ten minutes,
// counted from the first question it answered so.
func TestBusyVgwd(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	sys.state[VgwdUnit] = "active"
	sys.busy[VgwdUnit] = true
	sys.takes[VgwdUnit] = 10 * time.Second
	start := c.t
	l := newLoop(w, c, Want{})
	l.until(start.Add(BusyFor)) // questions up to 9:45, answered at 9:55
	if len(sys.did) != 0 {
		t.Fatalf("%v", sys.did)
	}
	l.until(start.Add(BusyFor + time.Second)) // 10:00
	if joined(sys.did) != "restart "+VgwdUnit || !sys.at[0].Equal(start.Add(BusyFor+10*time.Second)) {
		t.Fatalf("%v %v", sys.did, sys.at)
	}
	if ev := w.Status().Events; len(ev) != 1 || ev[0].Why != "it said it was busy for 10 minutes" {
		t.Fatalf("%+v", ev)
	}
}

// proc makes a process in a test's /proc.
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// install puts a file in a test's root as dpkg does: a new file renamed
// over the old one, so a new inode, even for the same content.
func install(t *testing.T, root, path, content string) {
	t.Helper()
	full := filepath.Join(root, path)
	must(t, os.MkdirAll(filepath.Dir(full), 0o755))
	must(t, os.WriteFile(full+".dpkg-new", []byte(content), 0o644))
	must(t, os.Rename(full+".dpkg-new", full))
}

// mapsLine is a line of /proc/<pid>/maps for the file at path as it is
// on disk now (its device and inode), at the n-th address range; ino
// other than 0 names a copy that is no longer on disk.
func mapsLine(t *testing.T, root, path string, n int, ino uint64) string {
	t.Helper()
	fi, err := os.Stat(filepath.Join(root, path))
	must(t, err)
	st := fi.Sys().(*syscall.Stat_t)
	gone := ""
	if ino == 0 {
		ino = st.Ino
	} else {
		gone = " (deleted)"
	}
	return fmt.Sprintf("7f%010x-7f%010x r-xp 00000000 %02x:%02x %d %s%s", n*0x1000, (n+1)*0x1000,
		unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev)), ino, path, gone)
}

// procWith makes a process in a test's /proc with these maps lines, the
// first the program's. The program's running copy can be read through
// map_files (it holds the program's content on disk now), as root reads
// it; the libraries' cannot, as for the watchdog. unit "" is a process
// of no service.
func procWith(t *testing.T, root string, pid int, unit, prog string, maps ...string) {
	t.Helper()
	dir := filepath.Join(root, "proc", strconv.Itoa(pid))
	must(t, os.RemoveAll(dir))
	must(t, os.MkdirAll(filepath.Join(dir, "map_files"), 0o755))
	cg := "0::/system.slice/" + unit + "/vrf/VR-OUT-01\n"
	if unit == "" {
		cg = "0::/user.slice/session-1.scope\n"
	}
	must(t, os.WriteFile(filepath.Join(dir, "cgroup"), []byte(cg), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "comm"), []byte(filepath.Base(prog)+"\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "maps"), []byte(strings.Join(maps, "\n")+"\n"), 0o644))
	must(t, os.Symlink(prog, filepath.Join(dir, "exe")))
	if len(maps) > 0 {
		if b, err := os.ReadFile(filepath.Join(root, prog)); err == nil {
			must(t, os.WriteFile(filepath.Join(dir, "map_files", mapName(strings.Fields(maps[0])[0])), b, 0o644))
		}
	}
}

// run makes a process that runs prog and libs as they are on disk now,
// each installed first ("<path> 1") when it is not there.
func run(t *testing.T, root string, pid int, unit, prog string, libs ...string) {
	t.Helper()
	var maps []string
	for i, f := range append([]string{prog}, libs...) {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			install(t, root, f, f+" 1")
		}
		maps = append(maps, mapsLine(t, root, f, i, 0))
	}
	procWith(t, root, pid, unit, prog, maps...)
}

const (
	charon = "/usr/sbin/charon-systemd"
	libch  = "/usr/lib/ipsec/libcharon.so.0"
	libssl = "/usr/lib/x86_64-linux-gnu/libssl.so.3"
)

// What a process runs is recorded once, by identity and content; a look
// at the disk again hashes only what changed; a reinstall of the same
// content is no reason to restart, other content is; the program is
// named first. Mappings that cannot be run, or not of the system's
// files, do not count.
func TestRecordAndCheck(t *testing.T) {
	root := t.TempDir()
	ike := "roswell-ike-VR-OUT-0001.service"
	run(t, root, 10, ike, charon, libch, libssl)
	maps, _ := os.ReadFile(filepath.Join(root, "proc/10/maps"))
	more := "7f0000004000-7f0000005000 rw-s 00000000 00:01 77 /dev/shm/x (deleted)\n" +
		"7f0000006000-7f0000007000 r-xp 00000000 00:01 78 /tmp/jit (deleted)\n" +
		"7f0000008000-7f0000009000 r--p 00000000 fe:01 79 /usr/share/locale/x.mo\n"
	must(t, os.WriteFile(filepath.Join(root, "proc/10/maps"), append(maps, more...), 0o644))
	var h Hasher
	rec := RecordProc(root, 10, &h)
	if len(rec.Files) != 3 || rec.Files[0].Path != charon || rec.Files[0].FromDisk || rec.Files[0].Hash == "" ||
		rec.Files[1].Path != libch || !rec.Files[1].FromDisk || rec.Files[1].Hash == "" {
		t.Fatalf("%+v %+v", rec.Files[0], rec.Files[1])
	}
	hashed := h.Hashed
	for range 3 {
		if f, d := rec.Check(root, &h); d {
			t.Fatalf("nothing changed: %+v", f)
		}
	}
	if h.Hashed != hashed {
		t.Fatalf("hashed %d files with nothing changed", h.Hashed-hashed)
	}
	install(t, root, libch, libch+" 1") // apt-get install --reinstall
	if f, d := rec.Check(root, &h); d {
		t.Fatalf("a reinstall of the same content: %+v", f)
	}
	if h.Hashed != hashed+1 || rec.Files[1].Disk.Ino == rec.Files[1].Ino {
		t.Fatalf("the reinstalled file: %d hashed, %+v", h.Hashed-hashed, rec.Files[1])
	}
	rec.Check(root, &h)
	if h.Hashed != hashed+1 {
		t.Fatal("hashed again")
	}
	install(t, root, libssl, "OpenSSL 3.5.5")
	if f, d := rec.Check(root, &h); !d || f.Path != libssl {
		t.Fatalf("%v %+v", d, f)
	}
	install(t, root, charon, "6.2.1")
	if f, d := rec.Check(root, &h); !d || f.Path != charon {
		t.Fatalf("the program first: %v %+v", d, f)
	}
	// Recorded only after its files were reinstalled with the same
	// content: the library's running copy cannot be read, so its being
	// replaced is enough; the program's is read through the process.
	run(t, root, 11, ike, charon)
	must(t, os.Remove(filepath.Join(root, "proc/11/maps")))
	procWith(t, root, 11, ike, charon, mapsLine(t, root, charon, 0, 0), mapsLine(t, root, libch, 1, 0))
	install(t, root, libch, libch+" 1")
	if f, d := Differs(root, 11, &h); !d || f.Path != libch || f.Hash != "" {
		t.Fatalf("%v %+v", d, f)
	}
	run(t, root, 12, ike, charon)
	install(t, root, charon, "6.2.1") // the same again
	if f, d := Differs(root, 12, &h); d {
		t.Fatalf("%+v", f)
	}
	install(t, root, charon, "6.2.2")
	if f, d := Differs(root, 12, &h); !d || f.Path != charon {
		t.Fatalf("%v %+v", d, f)
	}
	// A file gone from the disk is not what runs.
	must(t, os.Remove(filepath.Join(root, libssl)))
	if f, d := rec.Check(root, &h); !d || f.Path != charon {
		t.Fatalf("%v %+v", d, f)
	}
	if !rec.Files[2].differs() {
		t.Fatal("a removed library does not count")
	}
}

func TestProcs(t *testing.T) {
	root := t.TempDir()
	run(t, root, 10, "roswell-ike-OUT-0001.service", charon, libssl)
	run(t, root, 11, "frr.service", "/usr/lib/frr/zebra")
	ps := Procs(root)
	if len(ps) != 2 || ps[0].Unit != "roswell-ike-OUT-0001.service" || ps[1].Exe != "/usr/lib/frr/zebra" {
		t.Fatalf("%+v", ps)
	}
}

// dpkgStatus writes a test's dpkg status file: charon-systemd in the
// state given, and a field that differs at each write, as dpkg's does.
func dpkgStatus(t *testing.T, root, state string) {
	t.Helper()
	dir := filepath.Join(root, "var/lib/dpkg")
	must(t, os.MkdirAll(dir, 0o755))
	writes++
	text := "Package: libc6\nStatus: install ok installed\nVersion: 2.41\n\n" +
		"Package: charon-systemd\nStatus: install ok " + state + "\nVersion: 6.2.0-" + strconv.Itoa(writes) + "\n\n" +
		"Package: strongswan-starter\nStatus: deinstall ok config-files\n"
	// As dpkg does: a new file renamed into place.
	must(t, os.WriteFile(filepath.Join(dir, "status-new"), []byte(text), 0o644))
	must(t, os.Rename(filepath.Join(dir, "status-new"), filepath.Join(dir, "status")))
}

var writes int

// holdLock holds dpkg's front-end lock as apt does, until release. An
// open file description's lock, so that the test's own process, which
// also asks, sees it.
func holdLock(t *testing.T, root string) (release func()) {
	t.Helper()
	path := filepath.Join(root, DpkgLockFrontend)
	must(t, os.MkdirAll(filepath.Dir(path), 0o755))
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o640)
	must(t, err)
	lk := unix.Flock_t{Type: unix.F_WRLCK}
	must(t, unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &lk))
	return func() { f.Close() }
}

// scanUntil is vgw-watchdog's scan ticker on the test's clock: a scan every
// ScanEvery until t.
func scanUntil(w *Watcher, c *clock, want Want, t time.Time) {
	for c.t.Before(t) {
		w.Scan(want)
		c.add(ScanEvery)
	}
}

func TestReadDpkg(t *testing.T) {
	root := t.TempDir()
	if d := ReadDpkg(root, Dpkg{}); d.Busy || len(d.Unfinished) != 0 || d.Stamp != "" {
		t.Fatalf("no dpkg: %+v", d)
	}
	dpkgStatus(t, root, "installed")
	d := ReadDpkg(root, Dpkg{})
	if d.Busy || len(d.Unfinished) != 0 || d.Stamp == "" {
		t.Fatalf("%+v", d)
	}
	release := holdLock(t, root)
	if d2 := ReadDpkg(root, d); !d2.Busy || d2.Stamp != d.Stamp {
		t.Fatalf("the lock was not seen: %+v", d2)
	}
	release()
	if d2 := ReadDpkg(root, d); d2.Busy {
		t.Fatalf("a lock let go still seen")
	}
	dpkgStatus(t, root, "half-configured")
	d3 := ReadDpkg(root, d)
	if d3.Stamp == d.Stamp || joined(d3.Unfinished) != "charon-systemd" {
		t.Fatalf("%+v", d3)
	}
	dpkgStatus(t, root, "installed")
	must(t, os.MkdirAll(filepath.Join(root, DpkgUpdates), 0o755))
	must(t, os.WriteFile(filepath.Join(root, DpkgUpdates, "0001"), []byte("x"), 0o644))
	if d4 := ReadDpkg(root, d3); joined(d4.Unfinished) != "dpkg's journal" {
		t.Fatalf("%+v", d4)
	}
	// When dpkg last wrote it (D350).
	at := time.Date(2026, 12, 8, 21, 30, 41, 0, time.UTC)
	statusWritten(t, root, at)
	if d := ReadDpkg(root, Dpkg{}); !d.Written.Equal(at) || !d.Recent(at.Add(UpgradeRecent-time.Second)) ||
		d.Recent(at.Add(UpgradeRecent)) || d.Recent(at.Add(-2*time.Minute)) || (Dpkg{}).Recent(at) {
		t.Fatalf("written %s", d.Written)
	}
}

// An upgrade (the lab's on gw3, D340): nothing is restarted while dpkg's
// lock is held or a package is half done, and the IKE daemon whose
// library an upgrade changed is restarted once, Settle to Settle plus two
// scans after the upgrade is over: on 1.9.1 that took 4 to 7 minutes,
// two waits of 2 minutes one after the other on a one-minute scan, and
// any apt process (apt-get update, apt policy) moved them on. Such a
// process no longer counts.
func TestUpgradeRestartsSoonAfterItIsOver(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	root := w.Root
	ike := "roswell-ike-VR-OUT-0001.service"
	want := Want{Services: []Service{{Unit: ike, Probe: ProbeIKE}}}
	sys.state[ike] = "active"
	run(t, root, 10, ike, charon, libssl)
	run(t, root, 40, "", "/usr/bin/apt-get") // apt-get update
	dpkgStatus(t, root, "installed")
	start := c.t
	scanUntil(w, c, want, start.Add(10*time.Minute)) // nothing replaced: nothing done
	// apt starts; dpkg replaces the library halfway.
	release := holdLock(t, root)
	scanUntil(w, c, want, start.Add(11*time.Minute))
	install(t, root, libssl, "OpenSSL 3.5.5")
	dpkgStatus(t, root, "unpacked")
	scanUntil(w, c, want, start.Add(13*time.Minute))
	// Between two runs of dpkg: the lock let go, the package unpacked.
	release()
	scanUntil(w, c, want, start.Add(13*time.Minute+30*time.Second))
	if len(sys.did) != 0 {
		t.Fatalf("restarted during the upgrade: %v", sys.did)
	}
	sys.onRestart = func(unit string) {
		must(t, os.RemoveAll(filepath.Join(root, "proc", "10")))
		run(t, root, 11, ike, charon, libssl)
	}
	dpkgStatus(t, root, "installed")
	over := c.t
	scanUntil(w, c, want, over.Add(30*time.Minute))
	if joined(sys.did) != "restart "+ike {
		t.Fatalf("%v", sys.did)
	}
	if after := sys.at[0].Sub(over); after < Settle || after > Settle+2*ScanEvery {
		t.Fatalf("restarted %s after the upgrade was over", after)
	}
	if ev := w.Status().Events; len(ev) != 1 || ev[0].Why != "it ran "+libssl+", which an upgrade replaced" {
		t.Fatalf("%+v", ev)
	}
	if ps := w.Status().Problems; len(ps) != 0 {
		t.Fatalf("%+v", ps)
	}
}

// statusWritten sets when dpkg last wrote its status file, on the test's
// clock.
func statusWritten(t *testing.T, root string, at time.Time) {
	t.Helper()
	must(t, os.Chtimes(filepath.Join(root, DpkgStatus), at, at))
}

// A watchdog started during the dpkg run (D350): the product's postinst
// restarts it while dpkg is still at work, and its first look, ScanEvery
// later, may find dpkg already done. Found on the cluster with 1.11.0
// (D347): FRR, whose programs that run replaced, was then taken for files
// no upgrade explains and restarted after StaleWait, 127 and 133 seconds
// after dpkg ended, not 15 to 25. A status file dpkg wrote within
// UpgradeRecent before the watchdog's first look is an upgrade it saw;
// one written longer ago is not, and the files wait StaleWait as before.
// A first look that finds dpkg's lock held waits for its end, as always.
func TestWatchdogStartedDuringTheUpgrade(t *testing.T) {
	frr := "frr.service"
	zebra := "/usr/lib/frr/zebra"
	want := Want{Services: []Service{{Unit: frr}}}
	for _, tc := range []struct {
		name string
		ago  time.Duration // dpkg's last write before the first look
		lock bool          // dpkg still at work at the first look
		min  time.Duration // the restart, after dpkg ended
		max  time.Duration
	}{
		{"dpkg done just before the first look", 3 * time.Second, false, Settle, Settle + 2*ScanEvery},
		{"dpkg done at the first look", 0, false, Settle, Settle + 2*ScanEvery},
		{"dpkg still at work", 0, true, Settle, Settle + 2*ScanEvery},
		{"dpkg done 9 minutes before", 9 * time.Minute, false, 9 * time.Minute, 9*time.Minute + Settle + 2*ScanEvery},
		{"dpkg done 11 minutes before", 11 * time.Minute, false, 11*time.Minute + StaleWait, 11*time.Minute + StaleWait + FullScanEvery + ScanEvery},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, sys, _, c := newWatcher(t)
			root := w.Root
			sys.state[frr] = "active"
			// FRR runs 10.3; the run replaced its programs with 10.7.1.
			run(t, root, 10, frr, zebra)
			install(t, root, zebra, "zebra 10.7.1")
			sys.onRestart = func(string) {
				must(t, os.RemoveAll(filepath.Join(root, "proc", "10")))
				run(t, root, 11, frr, zebra)
			}
			dpkgStatus(t, root, "installed")
			over := c.t.Add(-tc.ago)
			if tc.lock {
				// The postinst's restart: dpkg ends before the
				// watchdog's second look.
				release := holdLock(t, root)
				scanUntil(w, c, want, c.t.Add(4*time.Second))
				release()
				dpkgStatus(t, root, "installed")
				over = c.t
			}
			statusWritten(t, root, over)
			scanUntil(w, c, want, over.Add(tc.max+ScanEvery))
			if joined(sys.did) != "restart "+frr {
				t.Fatalf("%v", sys.did)
			}
			if after := sys.at[0].Sub(over); after < tc.min || after > tc.max {
				t.Fatalf("restarted %s after dpkg ended, not %s to %s", after, tc.min, tc.max)
			}
			if ev := w.Status().Events; len(ev) != 1 || ev[0].Why != "it ran "+zebra+", which an upgrade replaced" {
				t.Fatalf("%+v", ev)
			}
			if ps := w.Status().Problems; len(ps) != 0 {
				t.Fatalf("%+v", ps)
			}
		})
	}
}

// A reinstall of the same content (apt-get install --reinstall: new
// inodes, the same bytes) restarts nothing and says nothing (D340); the
// files are hashed once after it, not at every look.
func TestIdenticalReinstallRestartsNothing(t *testing.T) {
	w, sys, run2, c := newWatcher(t)
	root := w.Root
	ike := "roswell-ike-VR-OUT-0001.service"
	want := Want{Services: []Service{{Unit: ike, Probe: ProbeIKE}}, Daemons: []Daemon{{Name: "snmpd", Argv: []string{"/usr/sbin/snmpd", "-f"}}}}
	sys.state[ike] = "active"
	run(t, root, 10, ike, charon, libch, libssl)
	run(t, root, 30, WatchUnit, "/usr/sbin/snmpd", libssl)
	dpkgStatus(t, root, "installed")
	scanUntil(w, c, want, c.t.Add(2*time.Minute))
	release := holdLock(t, root)
	scanUntil(w, c, want, c.t.Add(30*time.Second))
	for _, f := range []string{charon, libch, libssl, "/usr/sbin/snmpd"} {
		install(t, root, f, f+" 1")
	}
	release()
	dpkgStatus(t, root, "installed")
	scanUntil(w, c, want, c.t.Add(2*time.Minute))
	hashed := w.hasher.Hashed
	scanUntil(w, c, want, c.t.Add(30*time.Minute))
	if len(sys.did)+len(run2.restarted) != 0 || len(w.Status().Events) != 0 || len(w.Status().Problems) != 0 {
		t.Fatalf("%v %v %+v", sys.did, run2.restarted, w.Status())
	}
	if w.hasher.Hashed != hashed {
		t.Fatalf("%d files hashed again with nothing changed", w.hasher.Hashed-hashed)
	}
}

// A second upgrade 6 minutes after the first restart (in the lab, a
// downgrade) is acted on: the file the restart put in use was replaced
// again. On 1.9.1 the hold-off of 30 minutes left it to an admin, with a
// message that said the restart had not helped.
func TestSecondUpgradeIsActedOn(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	root := w.Root
	ike := "roswell-ike-VR-OUT-0001.service"
	want := Want{Services: []Service{{Unit: ike, Probe: ProbeIKE}}}
	sys.state[ike] = "active"
	install(t, root, libch, "6.0.1")
	pid := 10
	run(t, root, pid, ike, charon, libch)
	dpkgStatus(t, root, "installed")
	w.Scan(want)
	sys.onRestart = func(string) { // a new daemon runs the files on disk
		must(t, os.RemoveAll(filepath.Join(root, "proc", strconv.Itoa(pid))))
		pid++
		run(t, root, pid, ike, charon, libch)
	}
	upgrade := func(content string) {
		release := holdLock(t, root)
		scanUntil(w, c, want, c.t.Add(30*time.Second))
		install(t, root, libch, content)
		release()
		dpkgStatus(t, root, "installed")
	}
	upgrade("6.2.0")
	scanUntil(w, c, want, c.t.Add(6*time.Minute))
	if len(sys.did) != 1 {
		t.Fatalf("first upgrade: %v", sys.did)
	}
	firstAt := sys.at[0]
	upgrade("6.0.1")
	over := c.t
	scanUntil(w, c, want, over.Add(5*time.Minute))
	if joined(sys.did) != "restart "+ike+"; restart "+ike {
		t.Fatalf("second upgrade: %v", sys.did)
	}
	if after := sys.at[1].Sub(over); after < Settle || after > Settle+2*ScanEvery {
		t.Fatalf("restarted %s after the second upgrade", after)
	}
	ev := w.Status().Events
	if want := "it ran " + libch + ", which an upgrade replaced again after the watchdog restarted it at " + hhmm(firstAt); len(ev) != 2 || ev[1].Why != want {
		t.Fatalf("%+v", ev)
	}
	if ps := w.Status().Problems; len(ps) != 0 {
		t.Fatalf("%+v", ps)
	}
}

// A restart that does not cure the changed file is not repeated within
// StaleAgain, and the message says so and how an admin restarts it: the
// same process still running (it was not restarted), or a new one that
// runs another copy than the one on disk at the restart. After
// StaleAgain the watchdog tries once more.
func TestRestartThatDoesNotHelpIsHeldOff(t *testing.T) {
	for _, newProcess := range []bool{false, true} {
		w, sys, _, c := newWatcher(t)
		root := w.Root
		ike := "roswell-ike-VR-OUT-0002.service"
		want := Want{Services: []Service{{Unit: ike, Probe: ProbeIKE}}}
		sys.state[ike] = "active"
		run(t, root, 10, ike, charon, libch)
		if newProcess {
			sys.onRestart = func(string) {
				must(t, os.RemoveAll(filepath.Join(root, "proc", "10")))
				procWith(t, root, 11, ike, charon, mapsLine(t, root, charon, 0, 0), mapsLine(t, root, libch, 1, 999999))
			}
		}
		dpkgStatus(t, root, "installed")
		w.Scan(want)
		install(t, root, libch, "6.2.0")
		dpkgStatus(t, root, "installed") // an upgrade just over
		scanUntil(w, c, want, c.t.Add(10*time.Minute))
		if len(sys.did) != 1 {
			t.Fatalf("new process %v: %v", newProcess, sys.did)
		}
		ps := w.Status().Problems
		if len(ps) != 1 || ps[0].What != ike ||
			!strings.Contains(ps[0].Text, "The watchdog restarted it for this reason at "+hhmm(sys.at[0])+", but the restart did not help") ||
			!strings.Contains(ps[0].Text, "An admin must do the next action (vgw restart ike OUT-0002)") {
			t.Fatalf("new process %v: %+v", newProcess, ps)
		}
		scanUntil(w, c, want, sys.at[0].Add(StaleAgain+2*FullScanEvery))
		if len(sys.did) != 2 {
			t.Fatalf("new process %v, after StaleAgain: %v", newProcess, sys.did)
		}
	}
}

// A restart for replaced files that the limit of MaxActions an hour
// refuses is not a restart (D348): found on gw3 with D347, after FRR had
// been restarted three times, the watchdog recorded one all the same, said
// at its next look "after the watchdog restarted it for that at ...: the
// restart did not help" about a restart that never happened, and waited
// StaleAgain. Now it says that the limit holds the restart and when it
// will restart, never that a restart did not help, and restarts as soon as
// the limit allows.
func TestRestartRefusedByTheLimitIsNotARestart(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	root := w.Root
	frr := "frr.service"
	zebra := "/usr/lib/frr/zebra"
	want := Want{Services: []Service{{Unit: frr}}}
	sys.state[frr] = "active"
	run(t, root, 10, frr, zebra)
	dpkgStatus(t, root, "installed")
	w.Scan(want)
	// Three restarts in the last hour already (FRR failed and was started).
	first := c.t
	for range MaxActions {
		w.act(frr, "start", "it had failed")
		c.add(time.Minute)
	}
	sys.onRestart = func(string) {
		must(t, os.RemoveAll(filepath.Join(root, "proc", "10")))
		run(t, root, 11, frr, zebra)
	}
	// An upgrade of FRR 40 minutes later.
	c.t = first.Add(40 * time.Minute)
	release := holdLock(t, root)
	scanUntil(w, c, want, c.t.Add(30*time.Second))
	install(t, root, zebra, "10.7.1")
	release()
	dpkgStatus(t, root, "installed")
	free := first.Add(RestartWindow) // the first start leaves the window
	scanUntil(w, c, want, free.Add(-ScanEvery))
	if n := strings.Count(joined(sys.did), "restart "+frr); n != 0 {
		t.Fatalf("restarted past the limit: %v", sys.did)
	}
	ps := w.Status().Problems
	if len(ps) != 1 || ps[0].What != frr ||
		!strings.Contains(ps[0].Text, "runs "+zebra+", which an upgrade replaced") ||
		!strings.Contains(ps[0].Text, "3 times in the last hour") ||
		!strings.Contains(ps[0].Text, "restarts it at "+hhmm(free)) ||
		!strings.Contains(ps[0].Text, "systemctl restart "+frr) {
		t.Fatalf("while the limit holds: %+v", ps)
	}
	for _, e := range w.Status().Events {
		if e.Did == "restarted" {
			t.Fatalf("a restart said: %+v", e)
		}
	}
	// Restarted once the limit allows, not StaleAgain after the refusal.
	scanUntil(w, c, want, free.Add(FullScanEvery+ScanEvery))
	if joined(sys.did) != "start "+frr+"; start "+frr+"; start "+frr+"; restart "+frr {
		t.Fatalf("once the limit allows: %v", sys.did)
	}
	if at := sys.at[3]; at.Before(free) {
		t.Fatalf("restarted at %s, before the limit allowed (%s)", at, free)
	}
	ev := w.Status().Events
	if last := ev[len(ev)-1]; last.Did != "restarted" || last.Why != "it ran "+zebra+", which an upgrade replaced" {
		t.Fatalf("%+v", ev)
	}
	if ps := w.Status().Problems; len(ps) != 0 {
		t.Fatalf("after the restart: %+v", ps)
	}
	// Nothing said afterwards about a restart that did not help.
	scanUntil(w, c, want, c.t.Add(StaleAgain))
	if ps := w.Status().Problems; len(ps) != 0 {
		t.Fatalf("%+v", ps)
	}
}

// Packages left half installed with dpkg's locks free (a failed upgrade)
// hold every restart for changed files, and are said after HalfDoneFor;
// once they are configured, the restart follows.
func TestHalfInstalledPackagesHoldRestarts(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	root := w.Root
	ike := "roswell-ike-VR-OUT-0001.service"
	want := Want{Services: []Service{{Unit: ike, Probe: ProbeIKE}}}
	sys.state[ike] = "active"
	run(t, root, 10, ike, charon, libssl)
	w.Scan(want)
	install(t, root, libssl, "OpenSSL 3.5.5")
	dpkgStatus(t, root, "half-configured")
	scanUntil(w, c, want, c.t.Add(HalfDoneFor-ScanEvery))
	if ps := w.Status().Problems; len(ps) != 0 || len(sys.did) != 0 {
		t.Fatalf("%+v %v", ps, sys.did)
	}
	scanUntil(w, c, want, c.t.Add(time.Hour))
	ps := w.Status().Problems
	if len(sys.did) != 0 || len(ps) != 1 || ps[0].What != "dpkg" || !strings.Contains(ps[0].Text, "not fully installed: charon-systemd") {
		t.Fatalf("%+v %v", ps, sys.did)
	}
	dpkgStatus(t, root, "installed")
	over := c.t
	scanUntil(w, c, want, over.Add(2*time.Minute))
	if len(sys.did) != 1 || sys.at[0].Sub(over) > Settle+2*ScanEvery {
		t.Fatalf("%v %v", sys.did, sys.at)
	}
	if ps := w.Status().Problems; len(ps) != 1 || ps[0].What != ike {
		// Still the old process in the fake (nothing restarts it): said.
		t.Fatalf("%+v", ps)
	}
}

// Changed files in use: nothing while packages are installed, then one
// restart once the upgrade is over; again within StaleAgain is only said.
// vgwd's child is asked to end; a minor daemon is restarted by the
// watchdog itself; vgwd, whose files did not change, is left. A changed
// file no upgrade explains is restarted after StaleWait.
func TestScan(t *testing.T) {
	w, sys, run2, c := newWatcher(t)
	root := w.Root
	ike := "roswell-ike-VR-OUT-0001.service"
	want := Want{
		Services: []Service{{Unit: ike, Probe: ProbeIKE}, {Unit: "frr.service"}},
		Daemons:  []Daemon{{Name: "snmpd", Argv: []string{"/usr/sbin/snmpd", "-f"}}},
	}
	sys.state[ike] = "active"
	sys.main[VgwdUnit] = 20
	run(t, root, 10, ike, charon, libssl)
	run(t, root, 20, VgwdUnit, "/usr/sbin/vgwd")
	run(t, root, 21, VgwdUnit, "/usr/sbin/vgw-web")
	run(t, root, 30, WatchUnit, "/usr/sbin/snmpd", libssl)
	run(t, root, 31, "", "/usr/bin/bash", libssl) // not watched
	dpkgStatus(t, root, "installed")
	release := holdLock(t, root)
	w.Scan(want)
	install(t, root, libssl, "OpenSSL 3.5.5")
	install(t, root, "/usr/sbin/vgw-web", "vgw-web 1.9.2")
	c.add(time.Hour)
	w.Scan(want)
	if len(sys.did)+len(sys.termed)+len(run2.restarted) != 0 {
		t.Fatalf("acted while dpkg runs")
	}
	release()
	dpkgStatus(t, root, "installed")
	w.Scan(want) // dpkg wrote its status: over now
	c.add(Settle - time.Second)
	w.Scan(want)
	if len(sys.did)+len(sys.termed)+len(run2.restarted) != 0 {
		t.Fatalf("acted before the upgrade settled: %v %v %v", sys.did, sys.termed, run2.restarted)
	}
	c.add(time.Second)
	w.Scan(want)
	if joined(sys.did) != "restart "+ike || len(sys.termed) != 1 || sys.termed[0] != 21 || joined(run2.restarted) != "snmpd" {
		t.Fatalf("%v %v %v", sys.did, sys.termed, run2.restarted)
	}
	// Still changed after the restart (the same processes): said, not
	// restarted again, with what an admin does.
	c.add(FullScanEvery)
	w.Scan(want)
	if len(sys.did) != 1 || len(sys.termed) != 1 || len(run2.restarted) != 1 {
		t.Fatalf("%v %v %v", sys.did, sys.termed, run2.restarted)
	}
	var got []string
	for _, p := range w.Status().Problems {
		got = append(got, p.What+": "+p.Text[strings.Index(p.Text, "(")+1:strings.Index(p.Text, ")")])
	}
	if joined(got) != ike+": vgw restart ike OUT-0001; snmpd: systemctl restart "+WatchUnit+"; vgw-web: systemctl restart "+VgwdUnit {
		t.Fatalf("%v", got)
	}

	// No upgrade seen: a changed file is left StaleWait first.
	w2, sys2, _, c2 := newWatcher(t)
	sys2.state["frr.service"] = "active"
	want2 := Want{Services: []Service{{Unit: "frr.service"}}}
	run(t, w2.Root, 11, "frr.service", "/usr/lib/frr/zebra")
	w2.Scan(want2)
	install(t, w2.Root, "/usr/lib/frr/zebra", "zebra 10.3")
	scanUntil(w2, c2, want2, c2.t.Add(StaleWait))
	if len(sys2.did) != 0 {
		t.Fatalf("%v", sys2.did)
	}
	scanUntil(w2, c2, want2, c2.t.Add(FullScanEvery+ScanEvery))
	if joined(sys2.did) != "restart frr.service" {
		t.Fatalf("%v", sys2.did)
	}
}

// A service its package's scripts or an admin are starting or stopping
// is not restarted for changed files at that moment.
func TestScanLeavesAServiceThatIsChanging(t *testing.T) {
	w, sys, _, c := newWatcher(t)
	unit := "frr.service"
	want := Want{Services: []Service{{Unit: unit}}}
	sys.state[unit] = "activating"
	run(t, w.Root, 11, unit, "/usr/lib/frr/zebra")
	dpkgStatus(t, w.Root, "installed")
	w.Scan(want)
	install(t, w.Root, "/usr/lib/frr/zebra", "zebra 10.3")
	dpkgStatus(t, w.Root, "installed")
	scanUntil(w, c, want, c.t.Add(Settle+ScanEvery))
	if len(sys.did) != 0 {
		t.Fatalf("%v", sys.did)
	}
	sys.state[unit] = "active"
	scanUntil(w, c, want, c.t.Add(FullScanEvery+ScanEvery))
	if joined(sys.did) != "restart "+unit {
		t.Fatalf("%v", sys.did)
	}
}

// What an admin is told to run.
func TestAdminRestart(t *testing.T) {
	for unit, cmd := range map[string]string{
		"roswell-ike-VR-OUT-0003.service": "vgw restart ike OUT-0003",
		"frr.service":                     "systemctl restart frr.service",
		VgwdUnit:                          "systemctl restart " + VgwdUnit,
	} {
		if got := AdminRestart(unit); got != cmd {
			t.Errorf("%s: %s", unit, got)
		}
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
