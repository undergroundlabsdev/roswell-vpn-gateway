// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"roswell-vpn-gateway/internal/safefile"
	"roswell-vpn-gateway/internal/sshkey"
)

// The Linux accounts of the gateway's superusers (D322; admins until 1.6.0), for SSH
// (D321). sshd needs an account to log a name in. The keys it takes for it
// are the ones the gateway holds (D362), written here into files of root's;
// sudo's password is the gateway's, checked through PAM, so an account made
// here has none of its own.

const (
	// LoginGroup is the group whose members sudo lets do root's work, with
	// the gateway's password: the accounts made here, while they are wanted.
	LoginGroup = "roswell-admins"
	// KeyGroup is the group whose members SSH lets in with the gateway's
	// keys alone (D362): every account made here, the ones that were shut
	// too, and every one that was there and has the name of a superuser, as
	// the setup wizard's admin. An account never leaves it: the keys in its
	// home directory would open SSH again for somebody who was shut out.
	KeyGroup = "roswell-logins"
	// keyDir holds the keys, a file for each account. sshd reads it as the
	// account itself; only root writes it.
	keyDir = "etc/ssh/roswell-keys"
)

// loginsFile lists the accounts the sync made.
const loginsFile = "os-accounts.json"

// firstUser is the lowest number of a person's account on Debian; below it
// are root and the system's own, which the gateway never takes over.
const firstUser = 1000

var linuxName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// LinuxName reports whether a name can be a Linux account's.
func LinuxName(name string) bool { return linuxName.MatchString(name) }

// Login is one superuser's login over SSH: the name and the keys.
type Login struct {
	Name string
	Keys []sshkey.Key
}

func (l *Linux) loginsMade() map[string]bool {
	made := map[string]bool{}
	b, err := os.ReadFile(filepath.Join(l.StateDir, loginsFile))
	if err == nil {
		var names []string
		if json.Unmarshal(b, &names) == nil {
			for _, n := range names {
				made[n] = true
			}
		}
	}
	return made
}

func (l *Linux) saveLogins(made map[string]bool) error {
	var names []string
	for n := range made {
		names = append(names, n)
	}
	sort.Strings(names)
	b, _ := json.Marshal(names)
	return safefile.Write(filepath.Join(l.StateDir, loginsFile), b, 0o600)
}

// linuxUser is an account of the machine's own list.
type linuxUser struct {
	uid  int
	home string
}

func (l *Linux) users() (map[string]linuxUser, error) {
	b, err := os.ReadFile(l.path("etc/passwd"))
	if err != nil {
		return nil, err
	}
	out := map[string]linuxUser{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		if uid, err := strconv.Atoi(f[2]); err == nil {
			out[f[0]] = linuxUser{uid: uid, home: f[5]}
		}
	}
	return out, nil
}

// groupMembers are the accounts a group lists; nil and false when there is
// no such group.
func (l *Linux) groupMembers(group string) ([]string, bool) {
	b, err := os.ReadFile(l.path("etc/group"))
	if err != nil {
		return nil, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Split(line, ":"); len(f) == 4 && f[0] == group {
			return strings.FieldsFunc(f[3], func(r rune) bool { return r == ',' }), true
		}
	}
	return nil, false
}

// HomeKeys are what the files of a home directory say may log in.
type HomeKeys struct {
	Keys    []sshkey.Key
	Skipped []string // what was not taken, and why, without the keys
}

// HomeKeysOf reads the keys of those of the names whose Linux account was
// there before the gateway's rules for SSH apply to it (D362): the setup
// wizard's admin, or a user of the machine with the name of a superuser.
// Until now a key in its home directory logged it in; from now on the
// gateway's keys do, so these are to become such. An account that is under
// the rules already is not looked at again. One whose home directory cannot
// be read now is left out: it is not done with.
func (l *Linux) HomeKeysOf(names []string) map[string]HomeKeys {
	out := map[string]HomeKeys{}
	users, err := l.users()
	if err != nil {
		return out
	}
	made := l.loginsMade()
	under, _ := l.groupMembers(KeyGroup)
	for _, n := range names {
		u, there := users[n]
		if !there || u.uid < firstUser || made[n] || slices.Contains(under, n) || !filepath.IsAbs(u.home) {
			continue
		}
		if h, err := l.homeKeys(u); err == nil {
			out[n] = h
		}
	}
	return out
}

// homeKeys reads the files of one home directory. An error is one that says
// nothing about them: they may well log their owner in, only this process
// cannot read them now (a server of home directories that is away, a
// directory AppArmor keeps from it).
func (l *Linux) homeKeys(u linuxUser) (h HomeKeys, err error) {
	seen := map[string]bool{}
	for _, f := range []string{"authorized_keys", "authorized_keys2"} {
		name := filepath.Join(u.home, ".ssh", f)
		data, err := readKeyFile(l.path(u.home), filepath.Join(".ssh", f), u.uid)
		for _, e := range []error{unix.EACCES, unix.EPERM, unix.EIO, unix.ESTALE, unix.ETIMEDOUT, unix.EHOSTDOWN, unix.ENOTCONN} {
			if errors.Is(err, e) {
				return HomeKeys{}, fmt.Errorf("%s: %w", name, e)
			}
		}
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				h.Skipped = append(h.Skipped, fmt.Sprintf("%s: %v", name, err))
			}
			continue
		}
		keys, skipped := sshkey.ParseFile(data)
		for _, k := range keys {
			if !seen[k.Text()] {
				seen[k.Text()] = true
				h.Keys = append(h.Keys, k)
			}
		}
		for _, s := range skipped {
			h.Skipped = append(h.Skipped, fmt.Sprintf("%s, line %d: %s", name, s.Line, s.Why))
		}
	}
	return h, nil
}

// readKeyFile reads a file below a user's home directory. Root must not be
// led out of it by a link the user made, to a file the user cannot read;
// and it must be one that sshd took (StrictModes): owned by the user or
// root, and written by nobody else.
func readKeyFile(home, name string, uid int) ([]byte, error) {
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return nil, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, err
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1:
		return nil, errors.New("is not a file with one name; not read")
	case int(st.Uid) != uid && st.Uid != 0:
		return nil, errors.New("belongs to somebody else; SSH did not use it")
	case st.Mode&0o022 != 0:
		return nil, errors.New("can be written by others; SSH did not use it")
	case st.Size > 256<<10:
		return nil, errors.New("is too large")
	}
	b := make([]byte, st.Size)
	n, err := f.ReadAt(b, 0)
	if n < len(b) && err != nil {
		return nil, err
	}
	return b, nil
}

// keyFile is the file sshd reads for an account. Its first line says whose
// it is to whoever looks.
func keyFile(keys []sshkey.Key) []byte {
	var b bytes.Buffer
	b.WriteString("# Roswell VPN Gateway: the SSH keys of the gateway's account of this name. Written by vgwd; do not edit.\n")
	for _, k := range keys {
		b.WriteString(strings.TrimSpace(k.Text()+" "+sshkey.Comment(k.Comment)) + "\n")
	}
	return b.Bytes()
}

// putKeys writes an account's keys, or takes the file away when it has
// none, and reports whether one it had is gone.
func (l *Linux) putKeys(name string, keys []sshkey.Key) (lost bool, err error) {
	path := filepath.Join(l.path(keyDir), name)
	old, err := safefile.Read(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	now := map[string]bool{}
	for _, k := range keys {
		now[k.Text()] = true
	}
	sc := bufio.NewScanner(bytes.NewReader(old))
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) >= 2 && f[0] != "#" && !now[f[0]+" "+f[1]] {
			lost = true
		}
	}
	if len(keys) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return lost, err
		}
		return lost, nil
	}
	_, err = safefile.WriteIfChanged(path, keyFile(keys), 0o644, safefile.Keep, safefile.Keep)
	return lost, err
}

// SyncLogins lets exactly the superusers wanted log in over SSH, each with
// the gateway's keys of that account. It makes a Linux account for a name
// that has none, once; one that was there keeps its password, its groups
// and its sudo (the setup wizard's admin, D311), and its SSH alone comes
// under the gateway's rules. An account no longer wanted has no key and no
// session over SSH left (D362); one made here has no shell, no group and no
// process either. Keys go first and come last. It returns what it did that
// the log should say.
func (l *Linux) SyncLogins(ctx context.Context, wanted []Login) (notes []string, err error) {
	made := l.loginsMade()
	users, err := l.users()
	if err != nil {
		return nil, err
	}
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	dir := l.path(keyDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	// Also where the process's umask took the rights of others away: sshd
	// reads the files as the account that logs in.
	if err := os.Chmod(dir, 0o755); err != nil {
		return nil, err
	}
	under, _ := l.groupMembers(KeyGroup)
	want := map[string][]sshkey.Key{}
	for _, w := range wanted {
		if !LinuxName(w.Name) {
			continue
		}
		if u, there := users[w.Name]; there && u.uid < firstUser && !made[w.Name] {
			notes = append(notes, fmt.Sprintf("the account %s has the name of one of the operating system's own: it cannot log in over SSH as a superuser", w.Name))
			continue
		}
		want[w.Name] = w.Keys
	}
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)

	// Who may no longer, first: their keys, before anything that can fail.
	ended := map[string]bool{}
	if files, err := os.ReadDir(dir); err != nil {
		keep(err)
	} else {
		for _, f := range files {
			if _, ok := want[f.Name()]; ok {
				continue
			}
			if LinuxName(f.Name()) {
				ended[f.Name()] = true
			}
			keep(os.RemoveAll(filepath.Join(dir, f.Name())))
		}
	}
	var gone []string
	for n := range made {
		if _, ok := want[n]; !ok {
			gone = append(gone, n)
		}
	}
	sort.Strings(gone)
	for _, n := range gone {
		ended[n] = true
		if _, there := users[n]; !there {
			continue // deleted on the machine
		}
		_, err := l.run(ctx, "usermod", "--shell", "/usr/sbin/nologin", "--append", "--groups", KeyGroup, n)
		keep(err)
		if in, _ := l.groupMembers(LoginGroup); slices.Contains(in, n) {
			_, err := l.run(ctx, "gpasswd", "--delete", n, LoginGroup)
			keep(err)
		}
	}
	for _, n := range under {
		if _, ok := want[n]; !ok {
			ended[n] = true
		}
	}

	for _, n := range names {
		keys := want[n]
		lost, err := l.putKeys(n, keys)
		keep(err)
		if lost {
			ended[n] = true
		}
		u, there := users[n]
		switch {
		case !there:
			if _, err := l.run(ctx, "useradd", "--create-home", "--shell", "/bin/bash", "--groups", LoginGroup+","+KeyGroup, "--password", "*",
				"--comment", "Roswell VPN Gateway admin", n); err != nil {
				keep(fmt.Errorf("the account %s could not be made: %w", n, err))
				continue
			}
			made[n] = true
		case made[n]:
			_, err := l.run(ctx, "usermod", "--shell", "/bin/bash", "--append", "--groups", LoginGroup+","+KeyGroup, n)
			keep(err)
		case !slices.Contains(under, n):
			if _, err := l.homeKeys(u); err != nil && filepath.IsAbs(u.home) {
				notes = append(notes, fmt.Sprintf("the Linux account %s keeps the SSH it has, with the keys of its home directory, which cannot be read now to take them over: %v", n, err))
				continue
			}
			if _, err := l.run(ctx, "usermod", "--append", "--groups", KeyGroup, n); err != nil {
				keep(err)
				continue
			}
			notes = append(notes, fmt.Sprintf("the Linux account %s logs in over SSH with the gateway's keys from now on; ~/.ssh is not used for it", n))
		}
	}
	// Who was shut out before the rules began again is under them again.
	for _, n := range l.leftLogins() {
		u, there := users[n]
		if _, ok := want[n]; ok || !there || u.uid < firstUser || made[n] {
			continue
		}
		_, err := l.run(ctx, "usermod", "--append", "--groups", KeyGroup, n)
		keep(err)
		ended[n] = true
	}
	if firstErr == nil {
		if err := os.Remove(filepath.Join(l.StateDir, leftFile)); !errors.Is(err, fs.ErrNotExist) {
			keep(err)
		}
	}
	keep(l.saveLogins(made))

	var list []string
	for n := range ended {
		list = append(list, n)
	}
	sort.Strings(list)
	for _, n := range list {
		u, there := users[n]
		if !there || u.uid < firstUser {
			continue
		}
		_, wantedStill := want[n]
		if k := l.endLogins(u.uid, made[n] && !wantedStill); k > 0 {
			notes = append(notes, fmt.Sprintf("the open SSH sessions of %s were ended (%d processes)", n, k))
		}
	}
	return notes, firstErr
}

// process is what endLogins looks at.
type process struct {
	parent, uid int
	name        string
	// session is the login session's control group, when there is one, and
	// owner whose session it is: "su" and "sudo -u" run a user's process in
	// the session of somebody else.
	session string
	owner   int
}

var reSession = regexp.MustCompile(`(?m)^0::(/user\.slice/user-([0-9]+)\.slice/session-[^/]+\.scope)`)

func (l *Linux) processes() map[int]process {
	out := map[int]process{}
	dir, err := os.ReadDir(l.proc())
	if err != nil {
		return out
	}
	for _, d := range dir {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(l.proc(d.Name(), "status"))
		if err != nil {
			continue
		}
		p := process{uid: -1}
		for _, line := range strings.Split(string(b), "\n") {
			k, v, _ := strings.Cut(line, ":")
			switch v = strings.TrimSpace(v); k {
			case "Name":
				p.name = v
			case "PPid":
				p.parent, _ = strconv.Atoi(v)
			case "Uid":
				if f := strings.Fields(v); len(f) > 0 {
					if n, err := strconv.Atoi(f[0]); err == nil {
						p.uid = n
					}
				}
			}
		}
		if b, err := os.ReadFile(l.proc(d.Name(), "cgroup")); err == nil {
			if m := reSession.FindSubmatch(b); m != nil {
				p.session = string(m[1])
				p.owner, _ = strconv.Atoi(string(m[2]))
			}
		}
		out[pid] = p
	}
	return out
}

// sessionsOf picks the processes to end: the part of sshd that runs as the
// user and holds the connection, all it started, a shell root got with
// sudo included, and what the same login session holds besides (a tmux
// server). With all, every process of the user.
func sessionsOf(procs map[int]process, uid int, all bool) []int {
	end := map[int]bool{}
	sessions := map[string]bool{}
	for pid, p := range procs {
		if p.uid != uid {
			continue
		}
		if conn := p.name == "sshd-session" || p.name == "sshd"; conn || all {
			end[pid] = true
			if conn && p.session != "" && p.owner == uid {
				sessions[p.session] = true
			}
		}
	}
	for pid, p := range procs {
		if p.session != "" && sessions[p.session] {
			end[pid] = true
		}
	}
	for more := true; more; {
		more = false
		for pid, p := range procs {
			if !end[pid] && end[p.parent] {
				end[pid], more = true, true
			}
		}
	}
	var out []int
	for pid := range end {
		if pid > 1 && pid != os.Getpid() {
			out = append(out, pid)
		}
	}
	sort.Ints(out)
	return out
}

// endLogins ends the SSH sessions of a user of the machine (F53, D362),
// and with all every process it has. A login on the console is left alone.
// It reports how many processes it ended.
func (l *Linux) endLogins(uid int, all bool) int {
	kill := l.kill
	if kill == nil {
		kill = unix.Kill
	}
	n := 0
	// Again for what was started meanwhile.
	for try := 0; try < 3; try++ {
		pids := sessionsOf(l.processes(), uid, all)
		if len(pids) == 0 {
			break
		}
		for _, pid := range pids {
			if kill(pid, unix.SIGKILL) == nil {
				n++
			}
		}
	}
	return n
}
