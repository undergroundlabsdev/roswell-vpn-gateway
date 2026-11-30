// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The Linux accounts of the gateway's superusers and admins (D321): made
// once, with no password of their own, in roswell-admins; one no longer
// wanted is shut, not removed; an account the sync did not make is never
// touched.
func TestSyncLogins(t *testing.T) {
	exists := map[string]bool{"admin": true}
	var ran []string
	l := &Linux{SysRoot: t.TempDir(), StateDir: t.TempDir(), run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		if name == "id" {
			if exists[args[len(args)-1]] {
				return []byte("1000\n"), nil
			}
			return nil, errors.New("no such user")
		}
		ran = append(ran, cmd)
		if name == "useradd" {
			exists[args[len(args)-1]] = true
		}
		return nil, nil
	}}
	ctx := context.Background()
	if err := l.SyncLogins(ctx, []string{"alice", "admin", "bob"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"useradd --create-home --shell /bin/bash --groups roswell-admins --password * --comment Roswell VPN Gateway admin alice",
		"useradd --create-home --shell /bin/bash --groups roswell-admins --password * --comment Roswell VPN Gateway admin bob",
	}
	if strings.Join(ran, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ran:\n%s", strings.Join(ran, "\n"))
	}
	ran = nil
	if err := l.SyncLogins(ctx, []string{"alice", "admin"}); err != nil {
		t.Fatal(err)
	}
	want = []string{
		"usermod --shell /bin/bash --append --groups roswell-admins alice",
		"usermod --shell /usr/sbin/nologin bob",
		"gpasswd --delete bob roswell-admins",
	}
	if strings.Join(ran, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ran:\n%s", strings.Join(ran, "\n"))
	}
	for _, c := range ran {
		if strings.HasSuffix(c, " admin") {
			t.Errorf("the account admin was touched: %s", c)
		}
	}
}
