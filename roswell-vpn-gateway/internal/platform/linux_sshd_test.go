// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// Debian 13's /etc/pam.d/sshd, the lines that count.
const debianPAM = `# PAM configuration for the Secure Shell service

# Standard Un*x authentication.
@include common-auth

# Disallow non-root logins when /etc/nologin exists.
account    required     pam_nologin.so

# Standard Un*x authorization.
@include common-account

session    required     pam_loginuid.so
@include common-session
@include common-password
`

// The same as the releases from 1.6.0 to 1.11 left it.
var pam111 = strings.Replace(debianPAM, "@include common-auth\n", `# Roswell VPN Gateway (D321): the gateway checks the password and code of its own accounts.
auth [success=done ignore=ignore default=die] pam_roswell.so code
@include common-auth
`, 1)

const want112 = `
@include common-account
# Roswell VPN Gateway (D362): the gateway checks the role of its own accounts.
-account [success=ok ignore=ignore module_unknown=ignore default=bad] pam_roswell.so
`

const wantSession = `
@include common-session
# Roswell VPN Gateway (D362): and which of their keys it was.
-session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_roswell.so
`

func TestPAMOfSSH(t *testing.T) {
	for name, old := range map[string]string{"Debian's": debianPAM, "1.11's": pam111} {
		text, whole := pamSSHDText(old)
		if !whole || !strings.Contains(text, want112) || !strings.Contains(text, wantSession) || strings.Count(text, "pam_roswell") != 2 || strings.Contains(text, "D321") {
			t.Errorf("from %s:\n%s", name, text)
		}
		if again, _ := pamSSHDText(text); again != text {
			t.Errorf("from %s, changed again:\n%s", name, again)
		}
		var kept []string
		for _, l := range strings.Split(text, "\n") {
			if !strings.Contains(l, "pam_roswell") && !strings.Contains(l, "Roswell VPN Gateway") {
				kept = append(kept, l)
			}
		}
		if strings.Join(kept, "\n") != debianPAM {
			t.Errorf("from %s, something else changed:\n%s", name, text)
		}
	}
	if _, whole := pamSSHDText("account required pam_unix.so\n"); whole {
		t.Error("a file that is not Debian's")
	}
}

func sshMachine(t *testing.T, sshdSays map[string]string) (*machine, *bool) {
	t.Helper()
	m := newMachine(t)
	m.file("etc/pam.d/sshd", debianPAM, 0o644)
	refuse := false
	plain := m.run
	m.l.run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if m.fail != "" && strings.HasPrefix(name+" "+strings.Join(args, " "), m.fail) {
			return nil, errors.New("it failed")
		}
		if name == sshd {
			if args[0] == "-t" && refuse {
				return nil, errors.New("Bad configuration option")
			}
			return []byte(sshdSays[args[0]]), nil
		}
		return plain(ctx, name, args...)
	}
	return m, &refuse
}

const good = "usepam yes\npasswordauthentication no\nkbdinteractiveauthentication no\nauthenticationmethods publickey\n"

// SSH takes keys alone once the gateway is converted: written once, taken
// back when sshd does not accept it, and undone with the conversion.
func TestKeysOnlySSH(t *testing.T) {
	m, refuse := sshMachine(t, map[string]string{"-T": good})
	ctx := context.Background()
	notes, err := m.l.KeysOnlySSH(ctx)
	if err != nil || len(notes) != 0 || m.read(sshdAuth) != sshdAuthText {
		t.Fatalf("%v %v\n%s", notes, err, m.read(sshdAuth))
	}
	if m.read(pamOrig) != debianPAM || !strings.Contains(m.read(pamSSHD), want112) {
		t.Errorf("PAM:\n%s\nkept:\n%s", m.read(pamSSHD), m.read(pamOrig))
	}
	if len(m.ran) != 1 || !strings.Contains(m.ran[0], "reload") {
		t.Errorf("ran %v", m.ran)
	}
	// Again: nothing to do, sshd is not reloaded.
	m.ran = nil
	if _, err := m.l.KeysOnlySSH(ctx); err != nil || len(m.ran) != 0 {
		t.Errorf("again: %v, ran %v", err, m.ran)
	}
	m.sync(Login{"admin", nil}, Login{"alice", nil})
	if err := m.l.UndoKeysOnlySSH(ctx); err != nil || m.read(sshdAuth) != "" || strings.Join(m.in(KeyGroup), " ") != "alice" {
		t.Errorf("undone: %v %q, still under the rules: %v", err, m.read(sshdAuth), m.in(KeyGroup))
	}
	// What 1.11 wrote comes back when sshd refuses the new settings.
	m.file(sshdAuth, "# of before\n", 0o644)
	*refuse = true
	if _, err := m.l.KeysOnlySSH(ctx); err == nil || m.read(sshdAuth) != "# of before\n" {
		t.Errorf("refused by sshd: %v %q", err, m.read(sshdAuth))
	}
	// A site's own Match block that is read first and lets passwords in is
	// said.
	m, _ = sshMachine(t, map[string]string{"-T": strings.Replace(good, "passwordauthentication no", "passwordauthentication yes", 1)})
	if notes, err := m.l.KeysOnlySSH(ctx); err != nil || len(notes) == 0 || !strings.Contains(notes[0], "passwordauthentication no") {
		t.Errorf("another file's setting: %v %v", notes, err)
	}
}

// Whatever step fails, SSH is as it was as a whole (D364): the settings of a
// release before 1.12 ask a password and a code through PAM, so neither of
// the two files may change without the other.
func TestKeysOnlySSHThatFails(t *testing.T) {
	const conf111 = "# Roswell VPN Gateway (D321)\nKbdInteractiveAuthentication yes\n"
	for what, breaks := range map[string]func(m *machine, refuse *bool){
		"sshd does not accept a site's own file": func(_ *machine, refuse *bool) { *refuse = true },
		"sshd is not reloaded":                   func(m *machine, _ *bool) { m.fail = "systemctl try-reload-or-restart" },
		"the PAM file is not Debian's": func(m *machine, _ *bool) {
			m.file(pamSSHD, strings.Replace(pam111, "@include common-session\n", "", 1), 0o644)
		},
		"the PAM file cannot be written": func(m *machine, _ *bool) {
			if os.Getuid() == 0 {
				t.Skip("root writes everything")
			}
			m.file("etc/pam.d/sshd.roswell-orig", debianPAM, 0o644)
			if err := os.Chmod(m.l.path("etc/pam.d"), 0o555); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(m.l.path("etc/pam.d"), 0o755) })
		},
	} {
		m, refuse := sshMachine(t, map[string]string{"-T": good})
		m.file(pamSSHD, pam111, 0o644)
		m.file(sshdAuth, conf111, 0o644)
		breaks(m, refuse)
		pam := m.read(pamSSHD)
		if _, err := m.l.KeysOnlySSH(context.Background()); err == nil || errors.Is(err, ErrSSHHalf) {
			t.Errorf("%s: %v", what, err)
		}
		if m.read(pamSSHD) != pam || m.read(sshdAuth) != conf111 {
			t.Errorf("%s: left half way:\n%s\n%s", what, m.read(pamSSHD), m.read(sshdAuth))
		}
	}
	// A first conversion leaves nothing behind either.
	m, refuse := sshMachine(t, map[string]string{"-T": good})
	*refuse = true
	if _, err := m.l.KeysOnlySSH(context.Background()); err == nil || m.read(sshdAuth) != "" || m.read(pamOrig) != "" || m.read(pamSSHD) != debianPAM {
		t.Errorf("%v\n%s\n%s", err, m.read(sshdAuth), m.read(pamSSHD))
	}
}

// A gateway that went back to 1.11, or on which the product was removed,
// took the keys of the home directories again. When the gateway's rules
// come back, those are taken over as at the first upgrade, and the account
// keeps its SSH until they are (D364).
func TestBackFromAReleaseBefore(t *testing.T) {
	ctx := context.Background()
	for _, how := range []string{"1.11", "removed"} {
		m, _ := sshMachine(t, map[string]string{"-T": good})
		m.file("etc/passwd", m.read("etc/passwd")+"bob:x:1500:1500::/home/bob:/bin/bash\n", 0o644)
		if _, err := m.l.KeysOnlySSH(ctx); err != nil {
			t.Fatal(err)
		}
		m.sync(Login{"admin", nil}, Login{"alice", keys(t, desk)}, Login{"bob", nil})
		m.sync(Login{"admin", nil}, Login{"alice", keys(t, desk)}) // bob is none any more
		if m.l.RulesBegan() {
			t.Error("the rules began before there was anybody")
		}
		// Again, as at every upgrade: nobody is looked at.
		if _, err := m.l.KeysOnlySSH(ctx); err != nil || m.l.RulesBegan() || len(m.l.HomeKeysOf([]string{"admin"})) != 0 {
			t.Errorf("%s: an upgrade of 1.12: %v", how, err)
		}
		m.file("home/admin/.ssh/authorized_keys", laptop+"\n", 0o600)
		if how == "1.11" {
			m.file(sshdAuth, "KbdInteractiveAuthentication yes\n", 0o644)
			m.file(pamSSHD, pam111, 0o644)
		} else {
			_ = os.Remove(m.l.path(sshdAuth))
			m.file(pamSSHD, debianPAM, 0o644)
		}
		for i := 0; i < 2; i++ { // the second time after the first was cut short
			if i == 1 {
				_ = os.Remove(m.l.path(sshdAuth))
			}
			if _, err := m.l.KeysOnlySSH(ctx); err != nil {
				t.Fatal(err)
			}
		}
		// ~/.ssh goes on for admin; alice, made here, has the gateway's keys.
		if got := strings.Join(m.in(KeyGroup), " "); got != "alice" || !m.l.RulesBegan() {
			t.Errorf("%s: under the rules at once: %s", how, got)
		}
		found := m.l.HomeKeysOf([]string{"admin", "alice"})
		if len(found) != 1 || len(found["admin"].Keys) != 1 {
			t.Errorf("%s: found %+v", how, found)
		}
		m.sync(Login{"admin", found["admin"].Keys}, Login{"alice", keys(t, desk)})
		// Who had been shut out is under them again as well.
		if got := m.in(KeyGroup); len(got) != 3 || m.l.RulesBegan() || m.keyFileOf("admin") != 1 || m.keyFileOf("bob") != 0 {
			t.Errorf("%s: at the end: %v, admin has %d keys", how, got, m.keyFileOf("admin"))
		}
	}
}

// What the conversion looks at before it changes anything (D364).
func TestWhetherSSHCanBeSet(t *testing.T) {
	ctx := context.Background()
	m, refuse := sshMachine(t, nil)
	for _, pam := range []string{debianPAM, pam111} {
		m.file(pamSSHD, pam, 0o644)
		if err := m.l.SSHReady(ctx); err != nil {
			t.Errorf("%v", err)
		}
	}
	if len(m.ran) != 0 || m.read(pamSSHD) != pam111 {
		t.Errorf("changed something: %v", m.ran)
	}
	if _, err := os.Stat(m.l.path("run/sshd")); err == nil {
		t.Error("a directory was left behind")
	}
	*refuse = true
	if err := m.l.SSHReady(ctx); err == nil || !strings.Contains(err.Error(), "sshd -t") {
		t.Errorf("sshd refuses its settings: %v", err)
	}
	*refuse = false
	m.file(pamSSHD, "account required pam_unix.so\n", 0o644)
	if err := m.l.SSHReady(ctx); err == nil || !strings.Contains(err.Error(), "@include common-account") {
		t.Errorf("a PAM file of somebody's own: %v", err)
	}
	_ = os.Remove(m.l.path(pamSSHD))
	if err := m.l.SSHReady(ctx); err == nil || !strings.Contains(err.Error(), "openssh-server") {
		t.Errorf("no SSH server: %v", err)
	}
}

// What the real sshd makes of the settings: for every name the same one
// method, also where another file, read before or after, says otherwise; and
// the gateway's keys for a member of the group, which this test's own group
// stands in for.
func TestSshdReadsTheSettings(t *testing.T) {
	if _, err := os.Stat(sshd); err != nil {
		t.Skip("no sshd on this machine")
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	group, err := user.LookupGroupId(me.Gid)
	if err != nil {
		t.Skip("no group to test with")
	}
	dir := t.TempDir()
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, "host")).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v %s", err, out)
	}
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// As a cloud image has it, and a site's own file.
	put("50-cloud-init.conf", "PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n")
	put("roswell-auth.conf", strings.ReplaceAll(sshdAuthText, "Match Group "+KeyGroup, "Match Group "+group.Name))
	put("zz-site.conf", "GSSAPIAuthentication yes\nMatch User "+me.Username+"\n  PasswordAuthentication yes\n  AuthenticationMethods any\n")
	put("sshd_config", "HostKey "+filepath.Join(dir, "host")+"\nInclude "+dir+"/*.conf\nPasswordAuthentication yes\n")
	ask := func(who string) (method, keys string) {
		out, err := exec.Command(sshd, "-T", "-f", filepath.Join(dir, "sshd_config"), "-C", "user="+who+",host=h,addr=192.0.2.1").CombinedOutput()
		if err != nil {
			if strings.Contains(string(out), "/run/sshd") {
				t.Skip("sshd's directory is missing: no sshd runs here")
			}
			t.Fatalf("sshd -T for %s: %v\n%s", who, err, out)
		}
		var m []string
		for _, l := range strings.Split(string(out), "\n") {
			k, v, _ := strings.Cut(l, " ")
			switch k {
			case "passwordauthentication", "kbdinteractiveauthentication", "pubkeyauthentication", "authenticationmethods", "usepam":
				m = append(m, l)
			case "authorizedkeysfile":
				keys = v
			}
		}
		return strings.Join(m, "\n"), keys
	}
	mine, keys := ask(me.Username)
	if keys != "/etc/ssh/roswell-keys/%u" {
		t.Errorf("a superuser's keys: %s", keys)
	}
	for _, who := range []string{"root", "daemon", "nobody-of-that-name"} {
		other, keys := ask(who)
		if other != mine {
			t.Errorf("%s is told from a superuser:\n%s\n\n%s", who, other, mine)
		}
		if !strings.Contains(keys, ".ssh/authorized_keys") {
			t.Errorf("%s: the machine's own keys: %s", who, keys)
		}
	}
	for _, want := range strings.Split(strings.TrimSpace(good), "\n") {
		if !strings.Contains(mine, want) {
			t.Errorf("not %q:\n%s", want, mine)
		}
	}
}

// sshd passes over a file with keys that others than root could change, by
// one of the directories it lies in: a machine whose "/" is open to a group
// (a "tar" as root does it) would shut everybody out with the gateway's
// files, while keys in home directories, which sshd does not judge by "/",
// went on (found on the lab's cluster, D366). So SSH stays as it is there,
// and the checks before a conversion say it.
func TestKeysWhereSshdReadsNone(t *testing.T) {
	ctx := context.Background()
	for _, dir := range []string{"", "etc", "etc/ssh"} {
		m, _ := sshMachine(t, map[string]string{"-T": good})
		m.file(pamSSHD, pam111, 0o644)
		m.file(sshdAuth, "# of before\n", 0o644)
		if err := os.Chmod(m.l.path(dir), 0o775); err != nil {
			t.Fatal(err)
		}
		named := "chmod go-w /" + dir
		if err := m.l.SSHReady(ctx); err == nil || !strings.Contains(err.Error(), named) {
			t.Errorf("/%s open to a group, before a conversion: %v", dir, err)
		}
		if _, err := m.l.KeysOnlySSH(ctx); err == nil || errors.Is(err, ErrSSHHalf) || !strings.Contains(err.Error(), named) {
			t.Errorf("/%s open to a group: %v", dir, err)
		}
		if m.read(pamSSHD) != pam111 || m.read(sshdAuth) != "# of before\n" {
			t.Errorf("/%s open to a group, and something was changed", dir)
		}
		if err := os.Chmod(m.l.path(dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := m.l.KeysOnlySSH(ctx); err != nil || m.read(sshdAuth) != sshdAuthText {
			t.Errorf("/%s put right: %v", dir, err)
		}
		// The rules are in force and the directory is opened later: nothing
		// goes back to passwords, but it is said.
		if err := os.Chmod(m.l.path(dir), 0o777); err != nil {
			t.Fatal(err)
		}
		notes, err := m.l.KeysOnlySSH(ctx)
		if err != nil || len(notes) != 1 || !strings.Contains(notes[0], named) || m.read(sshdAuth) != sshdAuthText {
			t.Errorf("/%s opened later: %v %v", dir, notes, err)
		}
		_ = os.Chmod(m.l.path(dir), 0o755)
	}
}

// The comment names the page where the keys are since D382 (System, Users;
// the SSH Keys tab of a user), not the Accounts page of before (D386). A
// gateway that has the text of before has the rules in force: when sshd
// cannot read the keys, that is said and SSH is not stopped by it.
func TestTheRulesNameTheUsersPage(t *testing.T) {
	if strings.Contains(sshdAuthText, "Accounts page") || !strings.Contains(sshdAuthText, "System, Users") {
		t.Errorf("the comment names the page of before:\n%s", sshdAuthText)
	}
	ctx := context.Background()
	m, _ := sshMachine(t, map[string]string{"-T": good})
	m.file(pamSSHD, pam111, 0o644)
	m.file(sshdAuth, sshdAuthText1130, 0o644)
	if err := os.Chmod(m.l.path("etc"), 0o777); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(m.l.path("etc"), 0o755) }()
	notes, err := m.l.KeysOnlySSH(ctx)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "chmod go-w /etc") {
		t.Errorf("the text of 1.13.0, keys not read: %v %v", notes, err)
	}
	if m.read(sshdAuth) != sshdAuthText {
		t.Errorf("the text of 1.13.0 was not replaced:\n%s", m.read(sshdAuth))
	}
}

// All that sshd looks at on the way to an account's keys, at any time: the
// four directories and the file, the owner as well as the mode.
func TestWhySshdReadsNoKeys(t *testing.T) {
	m, _ := sshMachine(t, map[string]string{"-T": good})
	if _, err := m.l.KeysOnlySSH(context.Background()); err != nil {
		t.Fatal(err)
	}
	m.file(keyDir+"/admin", "ssh-ed25519 AAAA\n", 0o644)
	if err := m.l.KeysUnread(); err != nil {
		t.Fatalf("all is well: %v", err)
	}
	for _, path := range []string{"", "etc", "etc/ssh", keyDir, keyDir + "/admin"} {
		fi, err := os.Stat(m.l.path(path))
		if err != nil {
			t.Fatal(err)
		}
		for _, more := range []os.FileMode{0o020, 0o002} {
			if err := os.Chmod(m.l.path(path), fi.Mode().Perm()|more); err != nil {
				t.Fatal(err)
			}
			if err := m.l.KeysUnread(); err == nil || !strings.HasSuffix(err.Error(), ": chmod go-w /"+path) {
				t.Errorf("/%s with %o: %v", path, more, err)
			}
		}
		if err := os.Chmod(m.l.path(path), fi.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		// Somebody else's.
		m.l.owner = func(p string, uid uint32) uint32 {
			if p == m.l.path(path) {
				return 4242
			}
			return uid
		}
		if err := m.l.KeysUnread(); err == nil || !strings.HasSuffix(err.Error(), ": chown root:root /"+path) {
			t.Errorf("/%s of another user: %v", path, err)
		}
		m.l.owner = nil
	}
	if err := m.l.KeysUnread(); err != nil {
		t.Errorf("all put right: %v", err)
	}
}
