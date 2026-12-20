// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"roswell-vpn-gateway/internal/sshkey"
)

// Public keys made for these tests; their private keys were thrown away.
const (
	laptop = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxw alice@laptop"
	desk   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJsRgEd92pGkHToTQ4uWyBQpTmYGs6bbfWDZWFqCVrO09c7oLrb91jt3Xp4uTtQ2Scis7/tvEmZvMfV7aXQKJec= bob ecdsa"
	tower  = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC/6mx9NdGANfb80PLzwxcfpi2Yxu57GGUY6hORSEf151+DS6bZLfWpBszueReUWtMt8VKxANAdKIWka6RukKat2QKazCBXaOesZP0fuEIdFwN00Zd65bpF86TBIXFH1Ead7JzfCbx6Dm/xUhDEGXUSkC71rjzs4H411MVf1qlPhI31xd0zaVhUmoGrcpFJFZU/UuwtIsbt53LJUr6oYmlPY9C0lMcPihX/csMADXbPHM07a5quPP2PM4wQVzEaJGcnQ4fi5aO/RiWQnANyO70eVGH8EL+SVavyIhIg+addsVPIUiUPHQSb8ICDUg0nEBBL4BlwX5t9xmEYaKlrto91Fq+MkaysTXrV2c36QnQZjn9nIHFDM0bQ1fCvtZr9bwMrcR6BEELnVLhGPneFZ921RlMF0SGkmsalHyz0NDlB9oe3pYThVELlNbIKuM28k9Kb1TrLJskbk6WrN91372/rL6K2HJlWuNQG0XtTRiADvP8O1Pj9+iPcD3e4+IuM8VU= rsa3072"
)

func keys(t *testing.T, lines ...string) (out []sshkey.Key) {
	t.Helper()
	for _, s := range lines {
		k, err := sshkey.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}

// machine is a Linux machine's lists of accounts and groups, changed by
// the programs the sync runs.
type machine struct {
	t      *testing.T
	l      *Linux
	ran    []string
	killed []int
	fail   string // the command that fails
}

func (m *machine) file(name, text string, mode os.FileMode) {
	m.t.Helper()
	p := m.l.path(name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), mode); err != nil {
		m.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) read(name string) string {
	b, err := os.ReadFile(m.l.path(name))
	if err != nil {
		return ""
	}
	return string(b)
}

// group changes the members of a group.
func (m *machine) group(name string, change func([]string) []string) {
	m.t.Helper()
	lines := strings.Split(strings.TrimSpace(m.read("etc/group")), "\n")
	for i, line := range lines {
		if f := strings.Split(line, ":"); f[0] == name {
			list := strings.FieldsFunc(f[3], func(r rune) bool { return r == ',' })
			f[3] = strings.Join(change(list), ",")
			lines[i] = strings.Join(f, ":")
		}
	}
	m.file("etc/group", strings.Join(lines, "\n")+"\n", 0o644)
}

func (m *machine) run(_ context.Context, name string, args ...string) ([]byte, error) {
	m.ran = append(m.ran, name+" "+strings.Join(args, " "))
	who := args[len(args)-1]
	join := func(groups string) {
		for _, g := range strings.Split(groups, ",") {
			m.group(g, func(l []string) []string {
				if slices.Contains(l, who) {
					return l
				}
				return append(l, who)
			})
		}
	}
	for i, a := range args {
		if a == "--groups" {
			join(args[i+1])
		}
	}
	switch name {
	case "useradd":
		uid := 1000 + len(strings.Split(m.read("etc/passwd"), "\n"))
		m.file("etc/passwd", m.read("etc/passwd")+fmt.Sprintf("%s:x:%d:%d::/home/%s:/bin/bash\n", who, uid, uid, who), 0o644)
	case "gpasswd":
		m.group(who, func(l []string) []string {
			return slices.DeleteFunc(l, func(n string) bool { return n == args[1] })
		})
	}
	return nil, nil
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	m := &machine{t: t}
	m.l = &Linux{SysRoot: t.TempDir(), StateDir: t.TempDir(), run: m.run, kill: func(pid int, sig unix.Signal) error {
		m.killed = append(m.killed, pid)
		return os.RemoveAll(filepath.Join(m.l.SysRoot, "proc", fmt.Sprint(pid)))
	}}
	// As "/" is, whatever this test's own umask.
	if err := os.Chmod(m.l.SysRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	// The home directory is this test's own user's: a file of somebody
	// else's is not read.
	m.file("etc/passwd", fmt.Sprintf("root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nadmin:x:%d:1000::/home/admin:/bin/bash\n", os.Getuid()), 0o644)
	m.file("etc/group", "root:x:0:\nsudo:x:27:admin\nroswell-admins:x:990:\nroswell-logins:x:989:\n", 0o644)
	return m
}

func (m *machine) sync(wanted ...Login) []string {
	m.t.Helper()
	m.ran, m.killed = nil, nil
	notes, err := m.l.SyncLogins(context.Background(), wanted)
	if err != nil {
		m.t.Fatal(err)
	}
	return notes
}

func (m *machine) in(group string) []string {
	l, _ := m.l.groupMembers(group)
	return l
}

// keyFileOf are the keys sshd finds for an account.
func (m *machine) keyFileOf(name string) int {
	return strings.Count(m.read("etc/ssh/roswell-keys/"+name), " AAAA")
}

// The Linux accounts of the gateway's superusers (D321, D362): made once,
// with no password of their own; the keys are the gateway's, in files of
// root's; the account of the setup wizard, which was there, comes under the
// same rules and keeps the rest.
func TestSyncLogins(t *testing.T) {
	m := newMachine(t)
	m.sync(Login{"alice", keys(t, laptop, desk)}, Login{"admin", keys(t, tower)}, Login{"bob", nil})
	want := []string{
		"usermod --append --groups roswell-logins admin",
		"useradd --create-home --shell /bin/bash --groups roswell-admins,roswell-logins --password * --comment Roswell VPN Gateway admin alice",
		"useradd --create-home --shell /bin/bash --groups roswell-admins,roswell-logins --password * --comment Roswell VPN Gateway admin bob",
	}
	if !reflect.DeepEqual(m.ran, want) {
		t.Fatalf("ran:\n%s", strings.Join(m.ran, "\n"))
	}
	if m.keyFileOf("alice") != 2 || m.keyFileOf("admin") != 1 || m.keyFileOf("bob") != 0 {
		t.Errorf("keys: alice %d, admin %d, bob %d", m.keyFileOf("alice"), m.keyFileOf("admin"), m.keyFileOf("bob"))
	}
	if fi, err := os.Stat(m.l.path("etc/ssh/roswell-keys/alice")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("sshd reads the file as the account: %v %v", fi, err)
	}
	if !slices.Equal(m.in(LoginGroup), []string{"alice", "bob"}) {
		t.Errorf("sudo with the gateway's password: %v", m.in(LoginGroup))
	}
	// Again: admin is left as it is.
	m.sync(Login{"alice", keys(t, laptop, desk)}, Login{"admin", keys(t, tower)}, Login{"bob", nil})
	for _, c := range m.ran {
		if strings.HasSuffix(c, " admin") {
			t.Errorf("touched again: %s", c)
		}
	}
	// No longer superusers: no key, no shell for the ones made here, and
	// none of them ever leaves the group whose home keys sshd ignores.
	m.sync(Login{"alice", keys(t, laptop, desk)})
	want = []string{
		"usermod --shell /usr/sbin/nologin --append --groups roswell-logins bob",
		"gpasswd --delete bob roswell-admins",
		"usermod --shell /bin/bash --append --groups roswell-admins,roswell-logins alice",
	}
	if !reflect.DeepEqual(m.ran, want) {
		t.Fatalf("ran:\n%s", strings.Join(m.ran, "\n"))
	}
	if m.keyFileOf("admin") != 0 || m.read("etc/ssh/roswell-keys/admin") != "" {
		t.Error("the keys of admin stayed")
	}
	if got := m.in(KeyGroup); !slices.Equal(got, []string{"admin", "alice", "bob"}) {
		t.Errorf("under the gateway's rules: %v", got)
	}
}

// An account a release before 1.12 made and shut comes under the rules as
// well: a key in its home directory must not open SSH again (F53).
func TestAnAccountThatWasShutBefore(t *testing.T) {
	m := newMachine(t)
	m.file("etc/passwd", m.read("etc/passwd")+"old:x:1007:1007::/home/old:/usr/sbin/nologin\n", 0o644)
	if err := m.l.saveLogins(map[string]bool{"old": true}); err != nil {
		t.Fatal(err)
	}
	m.sync()
	if !slices.Contains(m.in(KeyGroup), "old") {
		t.Errorf("ran: %v", m.ran)
	}
}

// The operating system's own accounts are never taken over, whatever name
// a superuser has: root's login is the machine's.
func TestTheSystemsOwnAccounts(t *testing.T) {
	m := newMachine(t)
	notes := m.sync(Login{"root", keys(t, laptop)}, Login{"daemon", keys(t, laptop)})
	if len(m.ran) != 0 || m.keyFileOf("root") != 0 || len(notes) != 2 || len(m.in(KeyGroup)) != 0 {
		t.Errorf("ran %v, notes %v", m.ran, notes)
	}
}

// What a key in the home directory of an account did until now, the
// gateway's keys do from now on: they are found once (D362).
func TestHomeKeysOf(t *testing.T) {
	m := newMachine(t)
	m.file("home/admin/.ssh/authorized_keys", "# mine\n"+laptop+"\n"+`from="10.0.0.1" `+desk+"\n", 0o600)
	m.file("home/admin/.ssh/authorized_keys2", laptop+"\n"+tower+"\n", 0o644)
	m.file("root/.ssh/authorized_keys", desk+"\n", 0o600)
	got := m.l.HomeKeysOf([]string{"admin", "root", "daemon", "nobody"})
	if len(got) != 1 || len(got["admin"].Keys) != 2 || got["admin"].Keys[1].Comment != "rsa3072" {
		t.Fatalf("%+v", got)
	}
	if s := got["admin"].Skipped; len(s) != 1 || !strings.Contains(s[0], "/home/admin/.ssh/authorized_keys, line 3: options") || strings.Contains(s[0], "AAAA") {
		t.Errorf("%q", s)
	}
	m.sync(Login{"admin", got["admin"].Keys})
	if again := m.l.HomeKeysOf([]string{"admin"}); len(again) != 0 {
		t.Errorf("looked at again: %+v", again)
	}
}

// The user of the home directory cannot lead root to a file it could not
// read itself, nor have a file taken that sshd refused.
func TestHomeKeysThatAreNotRead(t *testing.T) {
	for what, put := range map[string]func(m *machine){
		"a link out of the home directory": func(m *machine) {
			m.file("root/keys", laptop+"\n", 0o600)
			m.file("home/admin/.ssh/x", "", 0o600)
			if err := os.Symlink(m.l.path("root/keys"), m.l.path("home/admin/.ssh/authorized_keys")); err != nil {
				t.Fatal(err)
			}
		},
		"the directory is a link": func(m *machine) {
			m.file("root/.ssh/authorized_keys", laptop+"\n", 0o600)
			m.file("home/admin/x", "", 0o600)
			if err := os.Symlink("../../root/.ssh", m.l.path("home/admin/.ssh")); err != nil {
				t.Fatal(err)
			}
		},
		"written by others": func(m *machine) { m.file("home/admin/.ssh/authorized_keys", laptop+"\n", 0o666) },
		"a FIFO": func(m *machine) {
			m.file("home/admin/.ssh/x", "", 0o600)
			if err := unix.Mkfifo(m.l.path("home/admin/.ssh/authorized_keys"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		m := newMachine(t)
		put(m)
		if got := m.l.HomeKeysOf([]string{"admin"})["admin"]; len(got.Keys) != 0 || len(got.Skipped) == 0 {
			t.Errorf("%s: %+v", what, got)
		}
	}
}

// A home directory that cannot be read now may hold the key its owner logs in
// with: the account keeps the SSH it has until it can be (D364).
func TestAHomeDirectoryThatCannotBeRead(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	m := newMachine(t)
	m.file("home/admin/.ssh/authorized_keys", laptop+"\n", 0o600)
	for _, dir := range []string{"home/admin", "home/admin/.ssh"} {
		if err := os.Chmod(m.l.path(dir), 0); err != nil {
			t.Fatal(err)
		}
		if got := m.l.HomeKeysOf([]string{"admin"}); len(got) != 0 {
			t.Errorf("%s: done with: %+v", dir, got)
		}
		if notes := m.sync(Login{"admin", nil}); slices.Contains(m.in(KeyGroup), "admin") || len(notes) != 1 || !strings.Contains(notes[0], "admin") {
			t.Errorf("%s: under the gateway's rules: %v, %q", dir, m.in(KeyGroup), notes)
		}
		if err := os.Chmod(m.l.path(dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := m.l.HomeKeysOf([]string{"admin"}); len(got["admin"].Keys) != 1 {
		t.Errorf("afterwards: %+v", got)
	}
	if m.sync(Login{"admin", keys(t, laptop)}); !slices.Contains(m.in(KeyGroup), "admin") {
		t.Error("afterwards: not under the gateway's rules")
	}
}

// proc puts a process into the machine.
func (m *machine) proc(pid, parent, uid int, name, cgroup string) {
	m.file(fmt.Sprintf("proc/%d/status", pid), fmt.Sprintf("Name:\t%s\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\n", name, parent, uid, uid, uid, uid), 0o644)
	m.file(fmt.Sprintf("proc/%d/cgroup", pid), "0::"+cgroup+"\n", 0o644)
}

// An account that lost its access, or a key, has its SSH sessions ended
// (F53, D362): the connection, what it started, also as root with sudo, and
// what stayed in the session. The console's session of the wizard's admin
// goes on, as do other people's.
func TestOpenSessionsEnd(t *testing.T) {
	mine := fmt.Sprintf("/user.slice/user-%d.slice/", os.Getuid())
	ssh, tty := mine+"session-5.scope", mine+"session-2.scope"
	start := func() (*machine, int) {
		m := newMachine(t)
		uid := os.Getuid()
		m.proc(1, 0, 0, "systemd", "/init.scope")
		m.proc(100, 1, 0, "sshd", "/system.slice/ssh.service")
		m.proc(200, 100, 0, "sshd-session", ssh) // the part that is root's
		m.proc(201, 200, uid, "sshd-session", ssh)
		m.proc(202, 201, uid, "bash", ssh)
		m.proc(203, 202, 0, "sudo", ssh)
		m.proc(204, 203, 0, "bash", "/system.slice/elsewhere")
		m.proc(205, 1, uid, "tmux", ssh)
		m.proc(300, 1, uid, "bash", tty) // the console
		m.proc(400, 100, 0, "sshd-session", "/user.slice/user-2000.slice/session-9.scope")
		// Somebody else, who works as this user for a moment ("sudo -u").
		m.proc(500, 1, 2000, "bash", "/user.slice/user-2000.slice/session-7.scope")
		m.proc(501, 500, 0, "sudo", "/user.slice/user-2000.slice/session-7.scope")
		m.proc(502, 501, uid, "bash", "/user.slice/user-2000.slice/session-7.scope")
		m.proc(401, 400, 2000, "sshd-session", "/user.slice/user-2000.slice/session-9.scope")
		return m, uid
	}
	want := []int{200, 201, 202, 203, 204, 205}
	ended := func(m *machine) []int {
		slices.Sort(m.killed)
		return m.killed
	}

	m, _ := start()
	if m.sync(Login{"admin", keys(t, laptop, desk)}); len(ended(m)) != 0 {
		t.Errorf("nothing was lost, and ended: %v", m.killed)
	}
	if m.sync(Login{"admin", keys(t, laptop, desk, tower)}); len(ended(m)) != 0 {
		t.Errorf("a key more, and ended: %v", m.killed)
	}
	if notes := m.sync(Login{"admin", keys(t, laptop)}); !slices.Equal(ended(m), want) || len(notes) != 1 {
		t.Errorf("a key less: ended %v, %v", m.killed, notes)
	}
	m, _ = start()
	m.sync(Login{"admin", keys(t, laptop)})
	if m.sync(); !slices.Equal(ended(m), want) {
		t.Errorf("no superuser any more: ended %v", m.killed)
	}
	// Without a key, from a password's login before the upgrade.
	m, _ = start()
	m.sync(Login{"admin", nil})
	if m.sync(); !slices.Equal(ended(m), want) {
		t.Errorf("no superuser any more, never a key: ended %v", m.killed)
	}
	// An account made here keeps no process at all.
	m, uid := start()
	if err := m.l.saveLogins(map[string]bool{"admin": true}); err != nil {
		t.Fatal(err)
	}
	if uid < firstUser {
		t.Skip("run as a user of the machine")
	}
	if m.sync(); !slices.Equal(ended(m), append(want, 300, 502)) {
		t.Errorf("an account made here: ended %v", m.killed)
	}
}
