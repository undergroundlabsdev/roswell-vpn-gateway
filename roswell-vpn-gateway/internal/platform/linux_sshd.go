// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"roswell-vpn-gateway/internal/safefile"
)

// SSH by public key alone (D362): what sshd and its PAM service are told on
// a converted gateway.

const (
	// sshdAuth keeps the name it had when SSH took a password and a code
	// (D321), so that a package of before, put back, writes it over.
	sshdAuth = "etc/ssh/sshd_config.d/roswell-auth.conf"
	pamSSHD  = "etc/pam.d/sshd"
	pamOrig  = "etc/pam.d/sshd.roswell-orig"
	sshd     = "/usr/sbin/sshd"
)

// sshdAuthText: what is in a Match block wins over every setting outside
// one, in whichever file, and over the Match blocks after it; Debian's
// sshd_config reads this directory before its own settings. UsePAM cannot
// be in one.
//
// Everybody is offered the same single method, so that a name shows
// nothing of whose it is. The only difference, where the keys of the
// gateway's superusers are, is not seen from outside.
const sshdAuthText = `# Roswell VPN Gateway (D362): SSH takes a public key and nothing else, for
# every name alike. Written by vgw-init; do not edit.
UsePAM yes
PasswordAuthentication no
KbdInteractiveAuthentication no
# The superusers of the gateway, now or before: the keys are the ones the
# gateway holds for the account (System, Users, the SSH Keys tab of the
# user; "vgw admin key"), not those of a home directory.
Match Group ` + KeyGroup + `
    AuthorizedKeysFile /` + keyDir + `/%u
    AuthorizedKeysCommand none
    TrustedUserCAKeys none
Match all
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AuthenticationMethods publickey
`

// sshdAuthText1130 is the text of 1.12.0 to 1.13.0, which named the
// Accounts page of before (D386). Its rules are the same: a gateway that has
// it has them in force.
const sshdAuthText1130 = `# Roswell VPN Gateway (D362): SSH takes a public key and nothing else, for
# every name alike. Written by vgw-init; do not edit.
UsePAM yes
PasswordAuthentication no
KbdInteractiveAuthentication no
# The superusers of the gateway, now or before: the keys are the ones the
# gateway holds for the account (the Accounts page, "vgw admin key"), not
# those of a home directory.
Match Group ` + KeyGroup + `
    AuthorizedKeysFile /` + keyDir + `/%u
    AuthorizedKeysCommand none
    TrustedUserCAKeys none
Match all
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AuthenticationMethods publickey
`

// What sshd's PAM service gets, each after the system's own lines of the
// kind: the gateway says, after sshd accepted a key, whether the account is
// a superuser still, and, when the session opens, whether the key is one of
// the account's, and writes the login into the audit record. A machine
// without the module, half removed, keeps its SSH (module_unknown, and "-"
// for no line in the log); "required" would shut everybody out, root too.
var pamLines = map[string]string{
	"@include common-account": "# Roswell VPN Gateway (D362): the gateway checks the role of its own accounts.\n-account [success=ok ignore=ignore module_unknown=ignore default=bad] pam_roswell.so",
	"@include common-session": "# Roswell VPN Gateway (D362): and which of their keys it was.\n-session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_roswell.so",
}

// pamSSHDText is sshd's PAM service with the gateway's lines, and without
// the password and code of the releases before 1.12. whole is false when a
// line they go after is not there.
func pamSSHDText(old string) (text string, whole bool) {
	var out []string
	put := 0
	for _, line := range strings.Split(strings.TrimRight(old, "\n"), "\n") {
		if strings.Contains(line, "pam_roswell.so") || strings.HasPrefix(line, "# Roswell VPN Gateway (D") {
			continue
		}
		out = append(out, line)
		if add := pamLines[strings.Join(strings.Fields(line), " ")]; add != "" {
			out = append(out, add)
			put++
		}
	}
	return strings.Join(out, "\n") + "\n", put == len(pamLines)
}

// ErrSSHHalf: a step failed, and what was changed before it could not be
// taken back either.
var ErrSSHHalf = errors.New("the settings of SSH are only partly changed")

// KeysOnlySSH has SSH take public keys and nothing else. It changes a
// converted gateway, or one being converted, alone: a machine that is not
// one yet keeps the SSH it has. Run again, it changes nothing. When a step
// fails it is an error, and all is as it was (D364), or the error is
// ErrSSHHalf too: sshd's settings and those of its PAM service belong
// together. It returns what the admin should know.
func (l *Linux) KeysOnlySSH(ctx context.Context) (notes []string, err error) {
	for _, g := range []string{LoginGroup, KeyGroup} {
		if _, there := l.groupMembers(g); !there {
			if _, err := l.run(ctx, "groupadd", "--system", g); err != nil {
				return nil, fmt.Errorf("group %s: %w", g, err)
			}
		}
	}
	if err := os.MkdirAll(l.path(keyDir), 0o755); err != nil {
		return nil, err
	}
	if err := os.Chmod(l.path(keyDir), 0o755); err != nil {
		return nil, err
	}
	unread := l.KeysUnread()
	pam, err := os.ReadFile(l.path(pamSSHD))
	if err != nil {
		return nil, err
	}
	text, whole := pamSSHDText(string(pam))
	if !whole {
		return nil, errPAM
	}
	before, err := os.ReadFile(l.path(sshdAuth))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if unread != nil && (bytes.Equal(before, []byte(sshdAuthText)) || bytes.Equal(before, []byte(sshdAuthText1130))) {
		// The rules are in force already, and were right to be.
		notes = append(notes, unread.Error())
	} else if unread != nil {
		return nil, unread
	}
	if text != string(pam) || !bytes.Equal(before, []byte(sshdAuthText)) {
		if err := l.beginRules(ctx, before); err != nil {
			return nil, err
		}
		if err := l.setSSH(ctx, before, pam, []byte(text)); err != nil {
			return nil, err
		}
	}
	// A Match block of another file that is read before this one wins.
	for _, who := range []string{"root", "nobody"} {
		out, err := l.run(ctx, sshd, "-T", "-C", "user="+who+",host=localhost,addr=127.0.0.1")
		if err != nil {
			break
		}
		have := strings.Split(strings.ToLower(string(out)), "\n")
		for _, want := range []string{"usepam yes", "passwordauthentication no", "kbdinteractiveauthentication no", "authenticationmethods publickey"} {
			if !slices.Contains(have, want) {
				notes = append(notes, fmt.Sprintf("a different file in /etc/ssh/sshd_config.d changes what SSH accepts (for %s not \"%s\"). Remove that setting", who, want))
			}
		}
	}
	return notes, nil
}

// KeysUnread says why sshd passes over the files with the gateway's keys,
// whatever is in them, or nil (D366): it takes none that others than root
// could put in place of them, so it looks at the owner and the mode of each
// file and of every directory down from "/". For a file in a home directory
// it looks no higher than that, so keys logged in there before on a machine
// where this says no.
func (l *Linux) KeysUnread() error {
	look := []string{"", "etc", "etc/ssh", keyDir}
	files, err := os.ReadDir(l.path(keyDir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, f := range files {
		if LinuxName(f.Name()) {
			look = append(look, filepath.Join(keyDir, f.Name()))
		}
	}
	for _, rel := range look {
		fi, err := os.Stat(l.path(rel))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid := st.Uid
			if l.owner != nil {
				uid = l.owner(l.path(rel), uid)
			}
			if uid != 0 && int(uid) != os.Geteuid() {
				return fmt.Errorf("sshd does not use keys from /%s, because root is not the owner of /%s. Use: chown root:root /%s", keyDir, rel, rel)
			}
		}
		if mode := fi.Mode().Perm(); mode&0o022 != 0 {
			return fmt.Errorf("sshd does not use keys from /%s, because users other than root can write to /%s (its mode is %04o). Use: chmod go-w /%s", keyDir, rel, mode, rel)
		}
	}
	return nil
}

var errPAM = fmt.Errorf("/%s is not the same as the file from Debian: the lines \"@include common-account\" and \"@include common-session\" are not both there", pamSSHD)

// setSSH writes the two files and has sshd read them. sshd's own come first:
// a machine that stops between the two has settings with which a key logs in.
func (l *Linux) setSSH(ctx context.Context, before, pam, text []byte) (err error) {
	conf, service, orig := l.path(sshdAuth), l.path(pamSSHD), l.path(pamOrig)
	_, oerr := os.Stat(orig)
	first := errors.Is(oerr, fs.ErrNotExist)
	defer func() {
		if err == nil {
			return
		}
		back := safefile.Write(service, pam, 0o644)
		if now, rerr := os.ReadFile(service); rerr == nil && bytes.Equal(now, pam) {
			back = nil // it was not changed, and perhaps cannot be
		}
		if len(before) > 0 {
			back = errors.Join(back, safefile.Write(conf, before, 0o644))
		} else if rerr := os.Remove(conf); !errors.Is(rerr, fs.ErrNotExist) {
			back = errors.Join(back, rerr)
		}
		if first {
			_ = os.Remove(orig)
		}
		if back != nil {
			err = errors.Join(ErrSSHHalf, err, back)
		}
	}()
	if err := os.MkdirAll(filepath.Dir(conf), 0o755); err != nil {
		return err
	}
	if err := safefile.Write(conf, []byte(sshdAuthText), 0o644); err != nil {
		return err
	}
	if err := l.testSSHD(ctx); err != nil {
		return err
	}
	if first {
		// As it was before the product, for its removal.
		if err := safefile.Write(orig, pam, 0o644); err != nil {
			return err
		}
	}
	if err := safefile.Write(service, text, 0o644); err != nil {
		return err
	}
	if _, err := l.run(ctx, "systemctl", "try-reload-or-restart", "ssh"); err != nil {
		// What runs has the settings of before, or will have them.
		defer func() { _, _ = l.run(ctx, "systemctl", "try-reload-or-restart", "ssh") }()
		return fmt.Errorf("sshd did not reload: %w", err)
	}
	return nil
}

// testSSHD has sshd look at its settings. It wants the directory its service
// makes also for that.
func (l *Linux) testSSHD(ctx context.Context) error {
	if err := os.Mkdir(l.path("run/sshd"), 0o755); err == nil {
		defer os.Remove(l.path("run/sshd"))
	}
	if _, err := l.run(ctx, sshd, "-t"); err != nil {
		return fmt.Errorf("sshd does not accept its settings (\"sshd -t\" shows which settings): %w", err)
	}
	return nil
}

// SSHReady says why KeysOnlySSH could not do its work on this machine, or
// nil; the checks before a conversion ask (D364). It changes nothing.
func (l *Linux) SSHReady(ctx context.Context) error {
	pam, err := os.ReadFile(l.path(pamSSHD))
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("/%s does not exist. The package openssh-server is not installed, or it is not complete", pamSSHD)
	}
	if err != nil {
		return err
	}
	if _, whole := pamSSHDText(string(pam)); !whole {
		return fmt.Errorf("%w. Put the lines back where the file from Debian has them (\"apt-get download openssh-server\" gets the file). Then do the check again", errPAM)
	}
	if err := l.KeysUnread(); err != nil {
		return err
	}
	return l.testSSHD(ctx)
}

// leftFile names the accounts that were under the gateway's rules for SSH
// when those began again.
const leftFile = "ssh-rules-began.json"

// RulesBegan reports whether the gateway's rules for SSH have just begun, on
// a machine that had them before: the accounts that were there before the
// product are to be looked at as at the first time (D364). SyncLogins ends
// it.
func (l *Linux) RulesBegan() bool {
	_, err := os.Stat(filepath.Join(l.StateDir, leftFile))
	return err == nil
}

func (l *Linux) leftLogins() (names []string) {
	b, err := os.ReadFile(filepath.Join(l.StateDir, leftFile))
	if err == nil {
		_ = json.Unmarshal(b, &names)
	}
	return names
}

// beginRules is for settings of sshd that did not have the gateway's rules:
// a release before 1.12 was put back meanwhile, or the product removed. The
// keys in the home directories logged in since, and new ones may be there.
// The accounts that are not the product's leave the group until vgwd has
// taken those over, as at the first upgrade, and it is told who they are.
func (l *Linux) beginRules(ctx context.Context, conf []byte) error {
	if bytes.Contains(conf, []byte("Match Group "+KeyGroup)) {
		return nil
	}
	made := l.loginsMade()
	under, _ := l.groupMembers(KeyGroup)
	out := slices.DeleteFunc(slices.Clone(under), func(n string) bool { return made[n] })
	if len(out) == 0 {
		return nil
	}
	all := append(l.leftLogins(), out...)
	slices.Sort(all)
	b, _ := json.Marshal(slices.Compact(all))
	if err := safefile.Write(filepath.Join(l.StateDir, leftFile), b, 0o600); err != nil {
		return err
	}
	for _, n := range out {
		if _, err := l.run(ctx, "gpasswd", "--delete", n, KeyGroup); err != nil {
			return err
		}
	}
	return nil
}

// UndoKeysOnlySSH gives a machine whose conversion is undone the SSH it
// had, with the keys of its home directories; sshd reads it at the restart
// that follows.
func (l *Linux) UndoKeysOnlySSH(ctx context.Context) error {
	var errs []error
	if err := os.Remove(l.path(sshdAuth)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	made := l.loginsMade()
	under, _ := l.groupMembers(KeyGroup)
	for _, n := range under {
		if !made[n] {
			_, err := l.run(ctx, "gpasswd", "--delete", n, KeyGroup)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
