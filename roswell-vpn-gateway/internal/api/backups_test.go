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
		"schedule": "daily", "time": "02:30", "passphrase": "a-passphrase-of-the-backups", "password": pw}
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
	if code, _ := e.call(webUID, "POST", "/api/v1/backups/run", tok, map[string]string{"password": pw}); code != 200 {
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

const backupsOn = "backups:\n  enabled: true\n  server: backup.lab.test\n  user: roswell\n  directory: /srv/b\n  host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n  schedule: daily\n  time: \"02:30\"\n  passphrase: a-passphrase-of-the-backups\n"

// F28 (D361): a backup is a gateway bundle, with every key of the gateway:
// a session alone does not send it elsewhere, on the page, in the raw
// editor or with a revision, nor has one made now. What does not change
// where it goes asks nothing.
func TestBackupsAskThePasswordAgain(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	inner := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		switch {
		case r.Op == control.OpBackup:
			*asked = append(*asked, r)
			return &control.Response{OK: true, Backup: &control.BackupInfo{}}, nil
		case r.Op == control.OpShow && r.Which == "revision" && r.Name == "moved":
			return &control.Response{OK: true, Text: stored + strings.Replace(backupsOn, "backup.lab.test", "evil.example", 1)}, nil
		case r.Op == control.OpShow && r.Which == "revision":
			return &control.Response{OK: true, Text: stored + strings.Replace(backupsOn, "02:30", "05:00", 1)}, nil
		}
		return inner(r)
	}
	inner(control.Request{Op: control.OpLoad, Text: stored + backupsOn})
	e.create("root2", accounts.RoleSuperuser)
	tok, _ := e.loginFully("root2")
	count := func(op, sub string) int {
		n := 0
		for _, r := range *asked {
			if r.Op == op && r.Sub == sub {
				n++
			}
		}
		return n
	}
	refused := func(what string, op, sub string, do func(password string) (int, map[string]any)) {
		t.Helper()
		for _, password := range []string{"", "not the password"} {
			n := count(op, sub)
			code, out := do(password)
			if code != http.StatusForbidden || out["error"] != "password" {
				t.Errorf("%s, password %q: %d %v", what, password, code, out)
			}
			if count(op, sub) != n {
				t.Errorf("%s, password %q: vgwd was asked", what, password)
			}
		}
		if code, out := do(pw); code != 200 {
			t.Errorf("%s, with the password: %d %v", what, code, out)
		}
		// The wrong passwords count; then as it was, for the next one.
		inner(control.Request{Op: control.OpLoad, Text: stored + backupsOn})
		for i := 0; i < accounts.MaxFailures-1; i++ {
			do("not the password")
		}
		if e.s.Accounts.Refused("root2", here) == nil {
			t.Errorf("%s: the wrong password was not counted", what)
		}
		if err := e.s.Accounts.SetPassword("root2", pw); err != nil {
			t.Fatal(err)
		}
	}
	body := func(change map[string]any) map[string]any {
		b := map[string]any{"enabled": true, "server": "backup.lab.test", "user": "roswell", "directory": "/srv/b", "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
			"schedule": "daily", "time": "02:30", "passphrase": "********"}
		for k, v := range change {
			b[k] = v
		}
		return b
	}
	for k, v := range map[string]any{"server": "evil.example", "port": 2222, "user": "x", "directory": "/tmp", "host_key": "ssh-ed25519 AAAAevil", "passphrase": "a-passphrase-of-the-attacker"} {
		refused("a new "+k, control.OpLoad, "", func(password string) (int, map[string]any) {
			return e.call(webUID, "PUT", "/api/v1/backups", tok, body(map[string]any{k: v, "password": password}))
		})
	}
	refused("a backup now", control.OpBackup, "run", func(password string) (int, map[string]any) {
		return e.call(webUID, "POST", "/api/v1/backups/run", tok, map[string]string{"password": password})
	})
	refused("the raw editor", control.OpLoad, "", func(password string) (int, map[string]any) {
		_, out := e.call(webUID, "GET", "/api/v1/config/candidate", tok, nil)
		return e.call(webUID, "PUT", "/api/v1/config/candidate", tok, map[string]string{"text": strings.Replace(out["text"].(string), "backup.lab.test", "evil.example", 1), "password": password})
	})
	refused("a revision", control.OpLoadRevision, "", func(password string) (int, map[string]any) {
		return e.call(webUID, "POST", "/api/v1/config/load-revision", tok, map[string]string{"id": "moved", "password": password})
	})
	// The schedule, switching them off, and another part ask nothing.
	for _, change := range []map[string]any{{"time": "03:30"}, {"enabled": false}, {"port": 22}} {
		if code, out := e.call(webUID, "PUT", "/api/v1/backups", tok, body(change)); code != 200 || out["saved"] != true {
			t.Errorf("%v: %d %v", change, code, out)
		}
	}
	_, out := e.call(webUID, "GET", "/api/v1/config/candidate", tok, nil)
	if code, out := e.call(webUID, "PUT", "/api/v1/config/candidate", tok, map[string]string{"text": out["text"].(string) + "login_notice: hello\n"}); code != 200 || out["saved"] != true {
		t.Errorf("another part in the raw editor: %d %v", code, out)
	}
	if code, out := e.call(webUID, "POST", "/api/v1/config/load-revision", tok, map[string]string{"id": "same"}); code != 200 || out["ok"] != true {
		t.Errorf("a revision with the same backups: %d %v", code, out)
	}
}

// An admin a directory knows has no password here: it is asked of the
// directory again.
func TestADirectoryAdminProvesThePasswordThere(t *testing.T) {
	e, d := withDirectory(t, false)
	inner := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op == control.OpBackup {
			return &control.Response{OK: true, Backup: &control.BackupInfo{}}, nil
		}
		return inner(r)
	}
	_, out := login(e, "dora", dirPW)
	tok := out["token"].(string)
	run := func(password string) int {
		code, _ := e.call(webUID, "POST", "/api/v1/backups/run", tok, map[string]string{"password": password})
		return code
	}
	if code := run("wrong"); code != http.StatusForbidden {
		t.Errorf("a wrong password: %d", code)
	}
	if code := run(dirPW); code != 200 {
		t.Errorf("the directory's password: %d", code)
	}
	d.down = true
	if code := run(dirPW); code != http.StatusForbidden {
		t.Errorf("a directory that does not answer: %d", code)
	}
	d.down = false
	for i := 0; i < accounts.MaxFailures-2; i++ {
		run("wrong")
	}
	if err := e.s.Accounts.Refused("dora", here); err != nil {
		t.Errorf("more than the wrong passwords were counted: %v", err)
	}
	if run("wrong"); e.s.Accounts.Refused("dora", here) == nil || run(dirPW) != http.StatusForbidden {
		t.Error("the wrong passwords were not counted")
	}
}
