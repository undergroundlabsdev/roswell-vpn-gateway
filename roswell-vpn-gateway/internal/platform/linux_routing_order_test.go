// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// The DAEMONS line that releases 1.9.2 to 1.10.0 wrote for Debian 13's FRR
// 10.3 (D338): FRR's own list with mgmtd moved before zebra.
const oldOrderLine = `DAEMONS="mgmtd zebra bgpd ripd ripngd ospfd ospf6d isisd babeld pimd pim6d ldpd nhrpd eigrpd sharpd pbrd staticd bfdd fabricd vrrpd pathd"`

func daemonsRoot(t *testing.T, daemons string) *Linux {
	t.Helper()
	l := &Linux{SysRoot: t.TempDir()}
	// A test cannot give files to the routing daemon's user.
	lookupFRRUser = func(string) (*user.User, error) { return nil, user.UnknownUserError("frr") }
	t.Cleanup(func() { lookupFRRUser = user.Lookup })
	p := l.path(frrDaemons)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(daemons), 0o644); err != nil {
		t.Fatal(err)
	}
	return l
}

func readDaemons(t *testing.T, l *Linux) string {
	t.Helper()
	b, err := os.ReadFile(l.path(frrDaemons))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The line an earlier release wrote comes out with its note, and gives the
// file back as it was before that release wrote it (D347); a second pass
// changes nothing; somebody else's DAEMONS line is left alone.
func TestDropDaemonOrder(t *testing.T) {
	const before = "bgpd=no\nospfd=no\n# DAEMONS=\"an example\"\nzebra_options=\"  -A 127.0.0.1 -s 90000000\"\nMAX_FDS=65536"
	l := daemonsRoot(t, before+"\n"+daemonOrderNote+"\n"+oldOrderLine)
	if changed, err := l.dropDaemonOrder(); err != nil || !changed {
		t.Fatalf("drop: %v %v", changed, err)
	}
	if got := readDaemons(t, l); got != before {
		t.Errorf("the file is not as it was:\n%s", got)
	}
	if changed, err := l.dropDaemonOrder(); err != nil || changed {
		t.Errorf("again: %v %v", changed, err)
	}
	// Not the last line (setDaemons appended a key after it).
	l = daemonsRoot(t, before+"\n"+daemonOrderNote+"\n"+oldOrderLine+"\nbfdd=no")
	if changed, _ := l.dropDaemonOrder(); !changed || readDaemons(t, l) != before+"\nbfdd=no" {
		t.Errorf("in the middle:\n%s", readDaemons(t, l))
	}
	// Somebody else's line is not the product's.
	other := before + "\nDAEMONS=\"zebra mgmtd staticd\""
	l = daemonsRoot(t, other)
	if changed, _ := l.dropDaemonOrder(); changed || readDaemons(t, l) != other {
		t.Errorf("another DAEMONS line was touched:\n%s", readDaemons(t, l))
	}
}

// An upgraded gateway's routing apply takes the old line out and restarts
// nothing: FRR reads the file at its next start (a restart would drop
// every BGP session for it).
func TestApplyRoutingDropsDaemonOrderNoRestart(t *testing.T) {
	const daemons = "bgpd=no\nospfd=no\nospf6d=no\nbfdd=no\nMAX_FDS=65536"
	l := daemonsRoot(t, daemons)
	var calls []string
	l.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		return nil, nil // FRR is running
	}
	const conf = "frr defaults traditional\n"
	if _, err := l.ApplyRouting(context.Background(), conf, Protocols{}); err != nil {
		t.Fatal(err)
	}
	// The release of before wrote its line; the configuration stays.
	if err := os.WriteFile(l.path(frrDaemons), []byte(daemons+"\n"+daemonOrderNote+"\n"+oldOrderLine), 0o644); err != nil {
		t.Fatal(err)
	}
	calls = nil
	changed, err := l.ApplyRouting(context.Background(), conf, Protocols{})
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Error("reported as a change of the routing configuration")
	}
	for _, c := range calls {
		if strings.Contains(c, "restart") || strings.Contains(c, "reload") || strings.Contains(c, "systemctl start") {
			t.Errorf("ran %q", c)
		}
	}
	if got := readDaemons(t, l); got != daemons {
		t.Errorf("the old line is still there:\n%s", got)
	}
}
