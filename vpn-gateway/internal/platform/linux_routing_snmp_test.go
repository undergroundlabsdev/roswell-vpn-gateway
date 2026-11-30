// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The option that loads the routing daemon's SNMP module (D246) goes into
// the options of the BGP and OSPF daemons and comes out again, and nothing
// else of the file changes.
func TestRoutingSNMPOption(t *testing.T) {
	dir := t.TempDir()
	l := &Linux{SysRoot: dir}
	path := l.path(frrDaemons)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	const before = "bgpd=yes\nzebra_options=\"  -A 127.0.0.1 -s 90000000\"\nbgpd_options=\"   -A 127.0.0.1\"\nospfd_options=\"  -A 127.0.0.1\"\nospf6d_options=\" -A ::1\"\nbfdd_options=\"   -A 127.0.0.1\"\n"
	if err := os.WriteFile(path, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	if l.RoutingSNMP() {
		t.Error("the module is there before it is installed")
	}
	mod := l.path("/usr/lib/x86_64-linux-gnu/frr/modules/bgpd_snmp.so")
	_ = os.MkdirAll(filepath.Dir(mod), 0o755)
	_ = os.WriteFile(mod, nil, 0o644)
	if !l.RoutingSNMP() {
		t.Error("the module is not found")
	}
	changed, err := l.setRoutingSNMP(true)
	if err != nil || !changed {
		t.Fatalf("on: %v %v", changed, err)
	}
	b, _ := os.ReadFile(path)
	for _, want := range []string{`bgpd_options="   -A 127.0.0.1 -M snmp"`, `ospfd_options="  -A 127.0.0.1 -M snmp"`, `ospf6d_options=" -A ::1 -M snmp"`,
		// the others are as they were
		`zebra_options="  -A 127.0.0.1 -s 90000000"`, `bfdd_options="   -A 127.0.0.1"`, "bgpd=yes"} {
		if !strings.Contains(string(b), want+"\n") {
			t.Errorf("lacks %s in:\n%s", want, b)
		}
	}
	// Again changes nothing; off gives the file back as it was.
	if changed, _ := l.setRoutingSNMP(true); changed {
		t.Error("the option was put in twice")
	}
	if changed, err := l.setRoutingSNMP(false); err != nil || !changed {
		t.Fatalf("off: %v %v", changed, err)
	}
	if b, _ = os.ReadFile(path); string(b) != before {
		t.Errorf("the file is not as it was:\n%s", b)
	}
	if changed, _ := l.setRoutingSNMP(false); changed {
		t.Error("taking out what is not there changed the file")
	}
}
