// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The domain of the management settings (D376) goes where the setup
// wizard puts it: into the line of /etc/hosts that names this machine,
// as its full name before the host name. No domain set leaves the line as
// it is; NoDomain leaves the host name alone on it. Nothing else changes.
func TestApplyManagementSetsTheDomain(t *testing.T) {
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	root := t.TempDir()
	l := &Linux{SysRoot: root, StateDir: t.TempDir(), run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		t.Errorf("a command was run: %s %v", name, args)
		return nil, nil
	}}
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	hosts := filepath.Join(root, "etc", "hosts")
	resolv := filepath.Join(root, "etc", "resolv.conf")
	old := "127.0.0.1\tlocalhost\n127.0.1.1\t" + host + ".lab.test\t" + host + "\n\n::1     localhost ip6-localhost ip6-loopback\n"
	const dns = "search lab.test\nnameserver 172.31.10.31\n"
	for p, text := range map[string]string{hosts: old, resolv: dns} {
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string {
		b, _ := os.ReadFile(p)
		return string(b)
	}
	ctx := context.Background()

	// No domain set: nothing changes.
	notes, err := l.ApplyManagement(ctx, "enX0", MgmtSettings{})
	if err != nil || len(notes) != 0 || read(hosts) != old {
		t.Fatalf("no domain: %v %v\n%s", notes, err, read(hosts))
	}

	// A domain: the full name changes, the rest of the file stays.
	notes, err = l.ApplyManagement(ctx, "enX0", MgmtSettings{Domain: "example.net"})
	want := "127.0.0.1\tlocalhost\n127.0.1.1\t" + host + ".example.net\t" + host + "\n\n::1     localhost ip6-localhost ip6-loopback\n"
	if err != nil || read(hosts) != want {
		t.Fatalf("domain: %v\n%q", err, read(hosts))
	}
	if strings.Join(notes, "\n") != "the full name of the gateway is set to "+host+".example.net (it was "+host+".lab.test)" {
		t.Fatalf("notes: %q", notes)
	}
	// The search domains are a setting of their own.
	if read(resolv) != dns {
		t.Fatalf("resolv.conf changed:\n%s", read(resolv))
	}
	if l.Domain() != "example.net" {
		t.Fatalf("the domain now: %q", l.Domain())
	}
	// The same again: no note, no write.
	if notes, err = l.ApplyManagement(ctx, "enX0", MgmtSettings{Domain: "example.net"}); err != nil || len(notes) != 0 {
		t.Fatalf("again: %v %v", notes, err)
	}

	// No domain: the host name alone.
	notes, err = l.ApplyManagement(ctx, "enX0", MgmtSettings{NoDomain: true})
	if err != nil || read(hosts) != "127.0.0.1\tlocalhost\n127.0.1.1\t"+host+"\n\n::1     localhost ip6-localhost ip6-loopback\n" {
		t.Fatalf("no domain: %v\n%q", err, read(hosts))
	}
	if strings.Join(notes, "\n") != "the gateway has no domain now (it was "+host+".example.net)" || l.Domain() != "" {
		t.Fatalf("notes: %q, domain %q", notes, l.Domain())
	}
	if notes, _ = l.ApplyManagement(ctx, "enX0", MgmtSettings{NoDomain: true}); len(notes) != 0 {
		t.Fatalf("again: %v", notes)
	}

	// A system without a line for this machine gets one.
	if err := os.WriteFile(hosts, []byte("127.0.0.1\tlocalhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err = l.ApplyManagement(ctx, "enX0", MgmtSettings{Domain: "lan"}); err != nil || read(hosts) != "127.0.0.1\tlocalhost\n127.0.1.1\t"+host+".lan\t"+host+"\n" {
		t.Fatalf("no line: %v\n%q", err, read(hosts))
	}
}
