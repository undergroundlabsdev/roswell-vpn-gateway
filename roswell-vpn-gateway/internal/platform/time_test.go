// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// What chrony is given (D372): the ntp.org pool when nothing is set, the
// admin's servers in place of it, or no source at all.
func TestChronySources(t *testing.T) {
	lines := func(text string) []string {
		var out []string
		for _, l := range strings.Split(text, "\n") {
			if l != "" && !strings.HasPrefix(l, "#") {
				out = append(out, l)
			}
		}
		return out
	}
	for _, c := range []struct {
		name string
		in   TimeSync
		want []string
	}{
		{"default", TimeSync{}, []string{"pool pool.ntp.org iburst"}},
		{"servers", TimeSync{Servers: []string{"ntp1.example.com", "192.0.2.123", "2001:db8::123"}},
			[]string{"server ntp1.example.com iburst", "server 192.0.2.123 iburst", "server 2001:db8::123 iburst"}},
		// A name of the NTP Pool Project is a pool: several servers.
		{"a pool by name", TimeSync{Servers: []string{"pool.ntp.org", "de.pool.ntp.org", "ntp.example.com"}},
			[]string{"pool pool.ntp.org iburst", "pool de.pool.ntp.org iburst", "server ntp.example.com iburst"}},
		{"off", TimeSync{Off: true}, nil},
	} {
		text := ChronySources(c.in)
		if got := lines(text); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if !strings.HasPrefix(text, "# ") {
			t.Errorf("%s: no comment says who writes the file:\n%s", c.name, text)
		}
	}
	// The same pool both ways: typed, or not set.
	if ChronySources(TimeSync{Servers: []string{"pool.ntp.org"}}) != ChronySources(TimeSync{}) {
		t.Error("pool.ntp.org typed is not the same as the default")
	}
}

// timeRoot is a machine in a directory, with chronyc and systemctl noted.
func timeRoot(t *testing.T) (*Linux, *[]string) {
	t.Helper()
	l := &Linux{SysRoot: t.TempDir(), StateDir: t.TempDir()}
	var ran []string
	l.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		ran = append(ran, strings.Join(append([]string{name}, args...), " "))
		return nil, nil
	}
	return l, &ran
}

func TestApplyTimeWritesOnlyAChange(t *testing.T) {
	l, ran := timeRoot(t)
	ctx := context.Background()
	if _, err := l.ApplyTime(ctx, TimeSync{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(l.path(ChronySourcesFile))
	if err != nil || string(b) != ChronySources(TimeSync{}) {
		t.Fatalf("the sources file: %q, %v", b, err)
	}
	if !slices.Equal(*ran, []string{"chronyc reload sources"}) {
		t.Fatalf("ran %q", *ran)
	}
	*ran = nil
	notes, err := l.ApplyTime(ctx, TimeSync{})
	if err != nil || len(*ran) != 0 || len(notes) != 0 {
		t.Fatalf("the same again: ran %q, notes %q, %v", *ran, notes, err)
	}
	if _, err := l.ApplyTime(ctx, TimeSync{Off: true}); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(l.path(ChronySourcesFile))
	if strings.Contains(string(b), "pool ") || !slices.Equal(*ran, []string{"chronyc reload sources"}) {
		t.Fatalf("off: %q, ran %q", b, *ran)
	}
	// chronyd that does not answer is started again if it runs; the file is
	// read at its next start in any case.
	*ran = nil
	l.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		*ran = append(*ran, strings.Join(append([]string{name}, args...), " "))
		if name == "chronyc" {
			return nil, os.ErrNotExist
		}
		return nil, nil
	}
	if _, err := l.ApplyTime(ctx, TimeSync{Servers: []string{"ntp.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*ran, []string{"chronyc reload sources", "systemctl try-restart chrony.service"}) {
		t.Fatalf("ran %q", *ran)
	}
}

// The setup wizard of a release before D372 wrote its time servers into
// Debian's sources directory. Until this gateway's section has a time
// setting, they stay in use; a setting replaces them and deletes the file.
func TestApplyTimeKeepsTheServersOfAnEarlierSetup(t *testing.T) {
	l, _ := timeRoot(t)
	ctx := context.Background()
	legacy := l.path(LegacySetupSources)
	if err := os.MkdirAll(filepath.Dir(legacy), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte("# Written by the Roswell VPN Gateway setup (vgw-setup).\nserver ntp1.example.com iburst\nserver 192.0.2.123 iburst\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := l.SetupSourcesOfEarlierRelease(); !slices.Equal(got, []string{"ntp1.example.com", "192.0.2.123"}) {
		t.Fatalf("read %q", got)
	}
	notes, err := l.ApplyTime(ctx, TimeSync{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(l.path(ChronySourcesFile))
	if string(b) != ChronySources(TimeSync{Servers: []string{"ntp1.example.com", "192.0.2.123"}}) {
		t.Fatalf("the default replaced the servers of the setup:\n%s", b)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "ntp1.example.com, 192.0.2.123") {
		t.Errorf("notes %q", notes)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("the file of the setup is gone before a setting replaced it")
	}
	if _, err := l.ApplyTime(ctx, TimeSync{Off: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("a setting did not delete the file of the setup")
	}
	if l.SetupSourcesOfEarlierRelease() != nil {
		t.Fatal("the deleted file is still read")
	}
	b, _ = os.ReadFile(l.path(ChronySourcesFile))
	if string(b) != ChronySources(TimeSync{Off: true}) {
		t.Fatalf("off:\n%s", b)
	}
}

// The setup wizard keeps its choice for vgwd, which puts it into the
// gateway's section at its next start (D372).
func TestSetupTimeChoiceIsKeptOnce(t *testing.T) {
	l, _ := timeRoot(t)
	if _, ok := l.SetupTimeChoice(); ok {
		t.Fatal("a choice without a setup")
	}
	for _, want := range []TimeSync{{}, {Servers: []string{"ntp.example.com"}}, {Off: true}} {
		if err := l.SaveSetupTimeChoice(want); err != nil {
			t.Fatal(err)
		}
		got, ok := l.SetupTimeChoice()
		if !ok || !slices.Equal(got.Servers, want.Servers) || got.Off != want.Off {
			t.Fatalf("kept %+v, %v; want %+v", got, ok, want)
		}
		fi, err := os.Stat(filepath.Join(l.StateDir, SetupTimeFile))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("the file: %v, %v", fi, err)
		}
	}
	if err := l.ForgetSetupTimeChoice(); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.SetupTimeChoice(); ok {
		t.Fatal("the choice is still there")
	}
	if err := l.ForgetSetupTimeChoice(); err != nil {
		t.Fatal("a second forget fails:", err)
	}
}

// Which server the clock follows, from chronyc's sources in columns.
func TestTimeNow(t *testing.T) {
	l, _ := timeRoot(t)
	l.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "chronyc" || strings.Join(args, " ") != "-n -c sources" {
			t.Fatalf("ran %s %q", name, args)
		}
		return []byte("^,+,192.0.2.10,2,6,377,12,0.000012,0.000013,0.012\n^,*,192.0.2.123,2,6,377,13,-0.000101,-0.000102,0.020\n^,?,2001:db8::123,0,6,0,-,0,0,0\n"), nil
	}
	got := l.TimeNow(context.Background())
	if !got.Known || got.Follows != "192.0.2.123" || got.Sources != 3 {
		t.Fatalf("%+v", got)
	}
	l.run = func(context.Context, string, ...string) ([]byte, error) { return []byte(""), nil }
	if got := l.TimeNow(context.Background()); !got.Known || got.Follows != "" || got.Sources != 0 {
		t.Fatalf("no source: %+v", got)
	}
	l.run = func(context.Context, string, ...string) ([]byte, error) { return nil, os.ErrNotExist }
	if got := l.TimeNow(context.Background()); got.Known {
		t.Fatalf("chrony does not answer: %+v", got)
	}
}

// The setup wizard gives chrony its choice at once, keeps it for vgwd, and
// waits for a time server to answer: then the clock is set from it. Off
// waits for nothing.
func TestUseTime(t *testing.T) {
	l, ran := timeRoot(t)
	l.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		*ran = append(*ran, strings.Join(append([]string{name}, args...), " "))
		if strings.Join(args, " ") == "-n sources" {
			return []byte("MS Name/IP address         Stratum Poll Reach LastRx Last sample\n^* 192.0.2.123  2   6   377    13   -101us[ -102us] +/-   20ms\n"), nil
		}
		return nil, nil
	}
	synced, _, err := l.UseTime(context.Background(), TimeSync{Servers: []string{"192.0.2.123"}}, 5*time.Second)
	if err != nil || !synced {
		t.Fatalf("synced %v, %v", synced, err)
	}
	if !slices.Contains(*ran, "chronyc makestep") {
		t.Errorf("the clock is not set: %q", *ran)
	}
	if got, ok := l.SetupTimeChoice(); !ok || !slices.Equal(got.Servers, []string{"192.0.2.123"}) {
		t.Errorf("the choice is not kept: %+v", got)
	}
	*ran = nil
	synced, _, err = l.UseTime(context.Background(), TimeSync{Off: true}, 5*time.Second)
	if err != nil || synced || slices.Contains(*ran, "chronyc -n sources") {
		t.Fatalf("off: synced %v, ran %q, %v", synced, *ran, err)
	}
	if got, ok := l.SetupTimeChoice(); !ok || !got.Off {
		t.Errorf("off is not kept: %+v", got)
	}
}
