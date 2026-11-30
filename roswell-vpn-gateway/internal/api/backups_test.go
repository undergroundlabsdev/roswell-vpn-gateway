// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
)

// The scheduled backups through the API (D320): read by those who read
// the configuration, without the passphrase; changed, scanned, tested and
// run by a superuser alone, as a gateway bundle is made.
func TestBackupsAPI(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	inner := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op == control.OpBackup {
			*asked = append(*asked, r)
			return &control.Response{OK: true, Backup: &control.BackupInfo{PublicKey: "ssh-ed25519 AAAAgw roswell@gw1",
				HostKeys: []control.BackupHostKey{{Line: "ssh-ed25519 AAAAhost", Fingerprint: "SHA256:x"}}}}, nil
		}
		return inner(r)
	}
	e.create("root2", accounts.RoleSuperuser)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("root2")
	// The placeholder is never a passphrase: on a first setup there is
	// none to keep, and the backups would be sealed with a known word.
	first := map[string]any{"enabled": true, "server": "backup.lab.test", "user": "roswell", "directory": "/srv/b", "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		"schedule": "daily", "time": "02:30", "passphrase": "********"}
	if code, out := e.call(webUID, "PUT", "/api/v1/backups", tok, first); code != 200 || out["saved"] == true {
		t.Fatalf("the placeholder was saved as the passphrase: %d %v", code, out)
	}
	in := map[string]any{"enabled": true, "server": "backup.lab.test", "user": "roswell", "directory": "/srv/b", "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		"schedule": "daily", "time": "02:30", "passphrase": "a-passphrase-of-the-backups"}
	if code, out := e.call(webUID, "PUT", "/api/v1/backups", tok, in); code != 200 || out["saved"] != true {
		t.Fatalf("save: %d %v", code, out)
	}
	var load control.Request
	for _, r := range *asked {
		if r.Op == control.OpLoad {
			load = r
		}
	}
	if !strings.Contains(load.Text, "passphrase: a-passphrase-of-the-backups") {
		t.Errorf("vgwd was given:\n%s", load.Text)
	}
	code, out := e.call(webUID, "GET", "/api/v1/backups", tok, nil)
	if code != 200 || strings.Contains(strings.ToLower(out["backups"].(map[string]any)["passphrase"].(string)), "a-passphrase") || out["public_key"] != "ssh-ed25519 AAAAgw roswell@gw1" {
		t.Errorf("read: %d %v", code, out)
	}
	if code, out := e.call(webUID, "POST", "/api/v1/backups/scan", tok, map[string]any{"server": "backup.lab.test", "port": 22}); code != 200 || !strings.Contains(strings.ToLower(strings.Join([]string{out["host_keys"].([]any)[0].(map[string]any)["fingerprint"].(string)}, "")), "sha256") {
		t.Errorf("scan: %d %v", code, out)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/backups/run", tok, nil); code != 200 {
		t.Errorf("run: %d", code)
	}
	if last := (*asked)[len(*asked)-1]; last.Op != control.OpBackup || last.Sub != "run" || last.By != "root2" {
		t.Errorf("vgwd was asked %+v", last)
	}
	atok, _ := e.loginFully("alice")
	for _, c := range []struct{ method, path string }{{"PUT", "/api/v1/backups"}, {"POST", "/api/v1/backups/run"}, {"POST", "/api/v1/backups/scan"}, {"POST", "/api/v1/backups/test"}} {
		if code, _ := e.call(webUID, c.method, c.path, atok, in); code != http.StatusForbidden {
			t.Errorf("an admin: %s %s: %d", c.method, c.path, code)
		}
	}
}
