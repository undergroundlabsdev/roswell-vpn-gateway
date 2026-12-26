// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxw alice@laptop"

// A key is taken as people give it: pasted after the command with or
// without quotes, from a file, or on standard input (D362).
func TestKeyText(t *testing.T) {
	file := filepath.Join(t.TempDir(), "id.pub")
	if err := os.WriteFile(file, []byte(testKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	asked := 0
	for _, args := range [][]string{{testKey}, strings.Fields(testKey), {file}, {}, {"-"}} {
		got, err := keyText(args, strings.NewReader(testKey+"\n"), func() { asked++ })
		if err != nil || strings.TrimSpace(got) != testKey {
			t.Errorf("%q: %q %v", args, got, err)
		}
	}
	if asked != 2 {
		t.Errorf("asked %d times", asked)
	}
	if _, err := keyText([]string{file + ".gone"}, nil, nil); err == nil {
		t.Error("a file that is not there")
	}
}

// What an admin reads at the upgrade, and with "vgw admin key check".
func TestKeyReport(t *testing.T) {
	list := func(text string) []sshAccount {
		var m map[string]any
		if err := json.Unmarshal([]byte(`{"accounts":`+text+`,"ssh_ready":true}`), &m); err != nil {
			t.Fatal(err)
		}
		l, ready := sshAccounts(m)
		if !ready {
			t.Error("not ready")
		}
		return l
	}
	const with = `"ssh":true,"ssh_keys":[{"name":"laptop","kind":"Ed25519","fingerprint":"SHA256:x","added":"2026-12-20T10:00:00Z"}]`
	for _, c := range []struct {
		accounts  string
		want, not []string
	}{
		{`[{"name":"admin","role":"superuser",` + with + `},{"name":"ro","role":"read-only","ssh_keys":[]}]`,
			[]string{"Each superuser who can log in over SSH has a key"}, []string{"These superusers have no key", "ro"}},
		{`[{"name":"admin","role":"superuser",` + with + `},{"name":"gf","role":"superuser","ssh":true,"ssh_keys":[]},{"name":"tina","role":"superuser","ssh":true,"ssh_keys":[]}]`,
			[]string{"so they cannot use SSH: gf, tina.", "vgw admin key add gf", "System, Users, select the name, then the tab SSH Keys"}, []string{"admin,", "Each superuser"}},
		{`[{"name":"dora@lab.test","role":"superuser","ssh":false,"ssh_keys":[]}]`,
			[]string{"These accounts can never log in over SSH, because no Linux account can have their name: dora@lab.test"}, []string{"key add", "Each superuser"}},
		{`[{"name":"admin","role":"superuser","no_password":true,"ssh":true,"ssh_keys":[]}]`,
			[]string{"vgw admin password admin", "vgw admin key add admin"}, nil},
		{`[]`, []string{"vgw admin create admin"}, []string{"Each superuser"}},
	} {
		got := keyReport(list(c.accounts))
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in\n%s", c.accounts, w, got)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("%s: %q in\n%s", c.accounts, n, got)
			}
		}
	}
}

// apiStandIn answers the API server's account requests and remembers them.
func apiStandIn(t *testing.T, list string) *[]map[string]string {
	t.Helper()
	dir, err := os.MkdirTemp("", "vgwk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var asked []map[string]string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		_ = json.NewDecoder(r.Body).Decode(&m)
		if m["op"] == "list" {
			fmt.Fprint(w, list)
			return
		}
		asked = append(asked, m)
		fmt.Fprint(w, `{"ok":true}`)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	sockets(t, filepath.Join(dir, "none"), sock)
	return &asked
}

// What "vgw admin key" asks of the API server: a key is named by its number
// in the list or by its fingerprint, never by a number that is not there.
func TestAdminKey(t *testing.T) {
	asked := apiStandIn(t, `{"ssh_ready":true,"accounts":[{"name":"alice","role":"superuser","ssh":true,"ssh_keys":[{"name":"a","fingerprint":"SHA256:first"},{"name":"b","fingerprint":"SHA256:second"}]}]}`)
	if rc := run([]string{"admin", "key", "add", "alice", testKey}); rc != 0 || len(*asked) != 1 || (*asked)[0]["op"] != "key-add" || (*asked)[0]["key"] != testKey {
		t.Fatalf("exit %d, %v", rc, *asked)
	}
	if rc := run([]string{"admin", "key", "add", "alice", "ssh-dss AAAA"}); rc != 1 || len(*asked) != 1 {
		t.Errorf("a weak key: exit %d, %v", rc, *asked)
	}
	for _, c := range []struct {
		key, want string
		rc        int
	}{{"2", "SHA256:second", 0}, {"SHA256:first", "SHA256:first", 0}, {"3", "", 1}, {"0", "", 1}} {
		*asked = nil
		if rc := run([]string{"admin", "key", "delete", "alice", c.key}); rc != c.rc {
			t.Errorf("%s: exit %d", c.key, rc)
		}
		if got := len(*asked) == 1 && (*asked)[0]["fingerprint"] == c.want; got != (c.rc == 0) {
			t.Errorf("%s: %v", c.key, *asked)
		}
	}
	if rc := run([]string{"admin", "key", "list", "nobody"}); rc != 1 {
		t.Errorf("the keys of nobody: exit %d", rc)
	}
}

// Where sshd takes none of the keys, the check and the adding of a key say
// so, with the command that puts it right (D366).
func TestKeyCheckWhereSshdReadsNoKeys(t *testing.T) {
	defer func(d time.Duration) { keyCheckWait = d }(keyCheckWait)
	keyCheckWait = 0
	const list = `{"ssh_ready":true,"ssh_problem":%q,"accounts":[{"name":"alice","role":"superuser","ssh":true,"ssh_keys":[{"name":"a","fingerprint":"SHA256:first"}]}]}`
	for problem, want := range map[string]int{"": 0, "others may write to /: chmod go-w /": 1} {
		apiStandIn(t, fmt.Sprintf(list, problem))
		var out strings.Builder
		if rc := keyCheck(0, &out); rc != want || strings.Contains(out.String(), "chmod go-w /\n") != (want == 1) {
			t.Errorf("%q: exit %d\n%s", problem, rc, out.String())
		}
	}
	if sshProblem(map[string]any{"ok": true}) != "" {
		t.Error("an API server that says nothing of it")
	}
}
