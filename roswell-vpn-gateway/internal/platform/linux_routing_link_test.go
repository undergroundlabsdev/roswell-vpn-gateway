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

// F8 (D361): /etc/frr is the routing daemon's own directory. A link that
// its user puts in the place of vtysh.conf or daemons is refused, and the
// content of the file it points at, which only root can read, is written
// nowhere.
func TestApplyRoutingRefusesLinks(t *testing.T) {
	const daemons = "bgpd=no\nospfd=no\nospf6d=no\nbfdd=no\nMAX_FDS=65536"
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{vtyshConf, frrDaemons} {
		for _, link := range []func(string, string) error{os.Symlink, os.Link} {
			l := daemonsRoot(t, daemons)
			lookupFRRUser = func(string) (*user.User, error) { return me, nil }
			l.run = func(context.Context, string, ...string) ([]byte, error) { return nil, nil }
			secret := filepath.Join(l.SysRoot, "cluster-ca.key")
			if err := os.WriteFile(secret, []byte("bgpd=yes\nTOP SECRET KEY\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(l.path(name))
			if err := link(secret, l.path(name)); err != nil {
				t.Fatal(err)
			}
			_, err := l.ApplyRouting(context.Background(), "frr defaults traditional\n", Protocols{})
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s: a link was not refused: %v", name, err)
			}
			for _, f := range []string{vtyshConf, frrDaemons} {
				fi, err := os.Lstat(l.path(f))
				if err != nil || !fi.Mode().IsRegular() || f == name {
					continue
				}
				if b, _ := os.ReadFile(l.path(f)); strings.Contains(string(b), "SECRET") {
					t.Errorf("%s holds what the link pointed at", f)
				}
			}
			if fi, _ := os.Lstat(l.path(name)); fi.Mode().IsRegular() && fi.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s was replaced by a readable file", name)
			}
		}
	}
}

// Both files are for root and the routing daemon's group only, also those
// an earlier release left readable by everybody, and an upgrade restarts
// nothing for it.
func TestApplyRoutingFileModes(t *testing.T) {
	const daemons = "bgpd=no\nospfd=no\nospf6d=no\nbfdd=no\nMAX_FDS=65536"
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	l := daemonsRoot(t, daemons)
	lookupFRRUser = func(string) (*user.User, error) { return me, nil }
	if err := os.WriteFile(l.path(vtyshConf), []byte(VtyshConf("service integrated-vtysh-config\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	const conf = "frr defaults traditional\n"
	if err := os.WriteFile(l.path(frrConf), []byte(conf), 0o640); err != nil {
		t.Fatal(err)
	}
	var calls []string
	l.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		return nil, nil
	}
	changed, err := l.ApplyRouting(context.Background(), conf, Protocols{})
	if err != nil || changed {
		t.Fatalf("changed %v, %v", changed, err)
	}
	for _, c := range calls {
		if strings.Contains(c, "start ") || strings.Contains(c, "reload") {
			t.Errorf("ran %q", c)
		}
	}
	for _, f := range []string{vtyshConf, frrDaemons} {
		if fi, err := os.Stat(l.path(f)); err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: mode %v, %v", f, fi.Mode(), err)
		}
	}
	if readDaemons(t, l) != daemons {
		t.Error("the daemons file changed")
	}
}

// frr-reload writes every command into its log, the passwords of neighbors
// and the keys of OSPF with it: the log, and those the rotation kept, are
// not for everybody. The directory is the routing daemon's user's, so a
// link there is not followed (found on the lab's cluster, D366).
func TestTheReloadLogIsNotForEverybody(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	const daemons = "bgpd=no\nospfd=no\nospf6d=no\nbfdd=no\nMAX_FDS=65536"
	l := daemonsRoot(t, daemons)
	lookupFRRUser = func(string) (*user.User, error) { return me, nil }
	l.run = func(context.Context, string, ...string) ([]byte, error) { return nil, nil }
	dir := filepath.Dir(l.path(frrReloadLog))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	apply := func() {
		t.Helper()
		if _, err := l.ApplyRouting(context.Background(), "frr defaults traditional\n", Protocols{}); err != nil {
			t.Fatal(err)
		}
	}
	mode := func(path string) os.FileMode {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}
	// None yet: it is there before frr-reload makes one.
	if apply(); mode(l.path(frrReloadLog)) != 0o640 {
		t.Errorf("a new one: %o", mode(l.path(frrReloadLog)))
	}
	other := filepath.Join(l.SysRoot, "other")
	for path, text := range map[string]string{l.path(frrReloadLog): "neighbor 10.0.0.1 password x\n", l.path(frrReloadLog) + ".1.gz": "old", other: "somebody else's"} {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(other, l.path(frrReloadLog)+".2.gz"); err != nil {
		t.Fatal(err)
	}
	apply()
	if a, b := mode(l.path(frrReloadLog)), mode(l.path(frrReloadLog)+".1.gz"); a != 0o640 || b != 0o640 {
		t.Errorf("those of an earlier release: %o %o", a, b)
	}
	if b, _ := os.ReadFile(l.path(frrReloadLog)); string(b) != "neighbor 10.0.0.1 password x\n" {
		t.Errorf("the log was changed: %q", b)
	}
	if mode(other) != 0o644 {
		t.Errorf("a link was followed: %o", mode(other))
	}
}
