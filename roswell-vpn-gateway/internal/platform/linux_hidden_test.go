// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// F42 (D363): what frr-reload says about a line it could not apply goes into
// the commit's error and the log without the passwords and keys: those of
// the new configuration and those of the one before.
func TestAFailedReloadShowsNoRoutingSecret(t *testing.T) {
	l := daemonsRoot(t, "bgpd=yes\nospfd=yes\nospf6d=no\nbfdd=no\nMAX_FDS=65536")
	conf := func(bgp, ospf string) string {
		return "router bgp 65001 vrf VR-01\n neighbor 169.254.1.2 password " + bgp + "\n!\nkey chain K\n key 1\n  key-string " + ospf + "\n  cryptographic-algorithm hmac-sha-256\n!\n"
	}
	l.run = func(context.Context, string, ...string) ([]byte, error) { return nil, nil }
	use := Protocols{BGP: true, OSPF: true}
	if _, err := l.ApplyRouting(context.Background(), conf("old-bgp-password", "old-ospf-key"), use); err != nil {
		t.Fatal(err)
	}
	for _, refusedOnly := range []bool{false, true} {
		said := "line 2: Failure to communicate[13] to bgpd, line:  neighbor 169.254.1.2 password new-bgp-password\n" +
			"frr-reload: Failed to execute no neighbor 169.254.1.2 password old-bgp-password\n" +
			"  key-string new-ospf-key\n['no key-string', 'old-ospf-key']\n"
		l.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name != frrReload {
				return nil, nil
			}
			if refusedOnly {
				return []byte(said + "Not authorized\n"), nil
			}
			return []byte(said), errors.New(name + " --reload: exit status 1: " + said)
		}
		_, err := l.ApplyRouting(context.Background(), conf("new-bgp-password", "new-ospf-key"), use)
		if err == nil {
			t.Fatal("a failed reload passed")
		}
		for _, s := range []string{"new-bgp-password", "old-bgp-password", "new-ospf-key", "old-ospf-key"} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s is in the error: %v", s, err)
			}
		}
		for _, s := range []string{"Failure to communicate[13] to bgpd", "neighbor 169.254.1.2 password ********", "Failed to execute"} {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("the error does not say %q: %v", s, err)
			}
		}
		if err := os.WriteFile(l.path(frrConf), []byte(conf("old-bgp-password", "old-ospf-key")), 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

// The system log has the routing daemon's own lines, and what an earlier
// release wrote.
func TestTheSystemLogShowsNoRoutingSecret(t *testing.T) {
	l := &Linux{run: func(context.Context, string, ...string) ([]byte, error) {
		return []byte("2026-12-20 gw1 vtysh[7]: line 9: % Unknown command:  neighbor 10.0.0.1 password s3cret-of-bgp\n2026-12-20 gw1 x[1]:  key-string s3cret-of-ospf\n2026-12-20 gw1 vgwd[2]: vgwd: the password was changed\n"), nil
	}}
	text, err := l.Journal(context.Background(), []string{"frr.service"}, 100)
	if err != nil || strings.Contains(text, "s3cret") || !strings.Contains(text, "neighbor 10.0.0.1 password ********\n") || !strings.Contains(text, "vgwd: the password ") {
		t.Errorf("%v\n%s", err, text)
	}
}

// Only the routing daemon's secrets are hidden (D365): the word after
// "password" in the audit record, and in what vgwd says of itself, is none.
func TestTheAuditRecordIsShownAsItIs(t *testing.T) {
	as := []string{
		"vgwd[2]: vgwd: vgw-api: audit: alice from 10.0.0.5: login: password accepted",
		"vgwd[2]: vgwd: vgw-api: audit: alice from 10.0.0.5: account bob: a new password was set",
		"vgwd[2]: vgwd: vgw-api: audit: neighbor x password y from 10.0.0.5: login refused: wrong name or password",
		"vgwd[2]: vgwd: cluster: a join was tried from 10.0.0.9 with a wrong one-time password (1 of 5 from there, 1 of 100 in all)",
		"vgwd[2]: vgwd: audit: root: commit: done",
	}
	hides := []string{
		"bgpd[7]: [ABCDE-12345][EC 1] line 9: % Unknown command:  password s3cret",
		"vtysh[7]: line 9: neighbor 10.0.0.1 password s3cret",
		"ospfd[7]:  ip ospf message-digest-key 1 md5 s3cret",
		"ospfd[7]:  area 0 virtual-link 10.0.0.1 authentication-key s3cret",
		"vgwd[2]: vgwd: reload the routing daemon: exit status 1: line 2: neighbor 10.0.0.1 password s3cret",
		"vgwd[2]:  no neighbor PEERS password s3cret",
		"vgwd[2]:   key-string s3cret",
		"vgwd[2]: vgwd: audit: alice: commit: failed: reload the routing daemon: exit status 1: neighbor 10.0.0.1 password s3cret",
		"bgpd[7]: two lines\n                         neighbor 10.0.0.1 password s3cret",
	}
	var in strings.Builder
	for _, s := range append(slices.Clone(hides), as...) {
		in.WriteString("2026-12-20T10:00:00+00:00 gw1 " + s + "\n")
	}
	l := &Linux{run: func(context.Context, string, ...string) ([]byte, error) { return []byte(in.String()), nil }}
	text, err := l.Journal(context.Background(), nil, 100)
	if err != nil || strings.Contains(text, "s3cret") || strings.Count(text, "********\n") != len(hides) {
		t.Errorf("%v\n%s", err, text)
	}
	for _, s := range as {
		if !strings.Contains(text, " gw1 "+s+"\n") {
			t.Errorf("changed: %s", s)
		}
	}
}

// F52 (D363): the file of a capture is root's alone from before tcpdump
// writes the first packet.
func TestACaptureIsNobodyElsesWhileItRuns(t *testing.T) {
	l := &Linux{SysRoot: t.TempDir()}
	if err := os.MkdirAll(filepath.Dir(l.path(captureNew)), 0o755); err != nil {
		t.Fatal(err)
	}
	// Left over, readable by everybody.
	if err := os.WriteFile(l.path(captureNew), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	writes := true
	l.run = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		file := ""
		for i, a := range args {
			if a == "-w" {
				file = args[i+1]
			}
		}
		st, err := os.Stat(file)
		if err != nil || st.Mode().Perm() != 0o600 || st.Size() != 0 {
			t.Errorf("when tcpdump starts: %v %v", st, err)
		}
		if !writes {
			return []byte("tcpdump: can't parse filter expression: syntax error\n"), errors.New("exit status 1")
		}
		// As tcpdump opens it.
		f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_, _ = f.WriteString("head and packets")
		if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
			t.Errorf("while it runs: %v", st.Mode())
		}
		return []byte("2 packets captured\n"), nil
	}
	if said, err := l.Capture(context.Background(), "enX0", "", 10, 10); err != nil || said != "2 packets captured" {
		t.Errorf("%q %v", said, err)
	}
	if b, err := l.CaptureData(); err != nil || string(b) != "head and packets" {
		t.Errorf("%q %v", b, err)
	}
	// A filter that cannot be read leaves no file, and is said.
	writes = false
	if _, err := l.Capture(context.Background(), "enX0", "x x", 10, 10); err == nil || !strings.Contains(err.Error(), "can't parse filter expression") {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(l.path(captureNew)); !os.IsNotExist(err) {
		t.Errorf("an empty file is left: %v", err)
	}
}
