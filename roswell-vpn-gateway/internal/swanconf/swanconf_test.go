// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package swanconf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseConformanceFiles(t *testing.T) {
	files, _ := filepath.Glob("../../conformance/*.expected.conf")
	if len(files) == 0 {
		t.Fatal("no conformance files")
	}
	for _, f := range files {
		data, _ := os.ReadFile(f)
		root, err := Parse(string(data))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		conns := root.Get("connections").Sections()
		if len(conns) != 1 {
			t.Fatalf("%s: %d connections", f, len(conns))
		}
		if _, ok := conns[0].Value("version"); !ok || conns[0].Get("children") == nil {
			t.Errorf("%s: incomplete parse", f)
		}
	}
}

func TestParseDetails(t *testing.T) {
	root, err := Parse(`# comment
connections {
    a {   # trailing comment
        remote_addrs = 1.2.3.4
        children {
            c1 { local_ts = 10.0.0.0/8 }
        }
    }
}
secrets {
    ike-a { secret = "has # hash" }
}`)
	if err != nil {
		t.Fatal(err)
	}
	c1 := root.Get("connections").Get("a").Get("children").Get("c1")
	if v, _ := c1.Value("local_ts"); v != "10.0.0.0/8" {
		t.Errorf("one-line section value = %q", v)
	}
	if v, _ := root.Get("connections").Get("a").Value("remote_addrs"); v != "1.2.3.4" {
		t.Errorf("remote_addrs = %q", v)
	}
	if v, _ := root.Get("secrets").Get("ike-a").Value("secret"); v != "has # hash" {
		t.Errorf("quoted value = %q", v)
	}
	if _, err := Parse("a {\n"); err == nil {
		t.Errorf("unclosed section accepted")
	}
	if _, err := Parse("}\n"); err == nil {
		t.Errorf("stray } accepted")
	}
	dn, _ := Parse("x {\n id = C=US, O=Example, CN=gw1  # dn\n}\n")
	if v, _ := dn.Get("x").Value("id"); v != "C=US, O=Example, CN=gw1" {
		t.Errorf("DN value = %q", v)
	}
	esc, _ := Parse(`s = "a\"b\\c"` + "\n")
	if v, _ := esc.Value("s"); v != `a"b\c` {
		t.Errorf("escaped value = %q", v)
	}
}
