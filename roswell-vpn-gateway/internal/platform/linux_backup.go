// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The scheduled backups' SSH (D320), with OpenSSH's own tools: the
// gateway's key, the server's keys, and the upload by SFTP.

// BackupSSH is how the gateway reaches its backup server. Dir holds the
// gateway's key and the pinned key of the server (known_hosts).
type BackupSSH struct {
	Server  string
	Port    int
	User    string
	HostKey string
	Dir     string
}

// hostKeyAlias names the server in known_hosts, whatever its address.
const hostKeyAlias = "roswell-backup"

// BackupKey makes the gateway's key in dir once, and returns its public
// half as one line.
func (l *Linux) BackupKey(ctx context.Context, dir, host string) (string, error) {
	key := filepath.Join(dir, "id_ed25519")
	if _, err := os.Stat(key); err != nil {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		if out, err := l.run(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "roswell@"+host, "-f", key); err != nil {
			return "", fmt.Errorf("the gateway cannot make the key for backups: %v: %s", err, bytes.TrimSpace(out))
		}
	}
	b, err := os.ReadFile(key + ".pub")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// BackupScan reads the server's public keys, one line each without the
// host's name.
func (l *Linux) BackupScan(ctx context.Context, server string, port int) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := l.run(ctx, "ssh-keyscan", "-T", "10", "-p", strconv.Itoa(port), "-t", "ed25519,ecdsa,rsa", "--", server)
	var keys []string
	for _, ln := range strings.Split(string(out), "\n") {
		f := strings.Fields(ln)
		if len(f) == 3 && !strings.HasPrefix(ln, "#") {
			keys = append(keys, f[1]+" "+f[2])
		}
	}
	if len(keys) == 0 {
		if err == nil {
			err = errors.New("the server does not answer")
		}
		return nil, fmt.Errorf("the gateway cannot read the keys of the server: %v", err)
	}
	return keys, nil
}

// sftp runs one batch against the server, with its pinned key alone and
// the gateway's key alone.
//
// The pinned key and the batch are files of this call alone: a test and a
// backup at the same minute do not take each other's.
func (l *Linux) sftp(ctx context.Context, s BackupSSH, batch string) error {
	call, err := os.MkdirTemp(s.Dir, "call-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(call)
	knownHosts := filepath.Join(call, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte(hostKeyAlias+" "+s.HostKey+"\n"), 0o600); err != nil {
		return err
	}
	file := filepath.Join(call, "batch")
	if err := os.WriteFile(file, []byte(batch), 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// -F /dev/null: no settings of root's own; the profile keeps ~/.ssh shut.
	out, err := l.run(ctx, "sftp", "-F", "/dev/null", "-b", file, "-P", strconv.Itoa(s.Port), "-i", filepath.Join(s.Dir, "id_ed25519"),
		"-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile="+knownHosts, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias="+hostKeyAlias, "-o", "BatchMode=yes", "-o", "ConnectTimeout=20",
		s.User+"@"+sshHost(s.Server))
	if err != nil {
		// sftp says what went wrong last.
		said := strings.TrimSpace(string(out))
		if i := strings.LastIndexByte(said, '\n'); i >= 0 {
			said = said[i+1:]
		}
		if said == "" {
			said = err.Error()
		}
		return errors.New(said)
	}
	return nil
}

// sshHost writes an IPv6 address in brackets: sftp would read its first
// part as the host and the rest as a path.
func sshHost(server string) string {
	if strings.Contains(server, ":") {
		return "[" + server + "]"
	}
	return server
}

// sftpQuote puts a path in double quotes for an sftp batch; the
// configuration allows no quote, backslash or line break in it.
func sftpQuote(s string) string { return `"` + s + `"` }

// BackupPut uploads a file as name into the server's directory.
func (l *Linux) BackupPut(ctx context.Context, s BackupSSH, local, dir, name string) error {
	return l.sftp(ctx, s, "put "+sftpQuote(local)+" "+sftpQuote(strings.TrimRight(dir, "/")+"/"+name)+"\n")
}

// BackupTest lists the server's directory: the key, the account and the
// directory all work.
func (l *Linux) BackupTest(ctx context.Context, s BackupSSH, dir string) error {
	return l.sftp(ctx, s, "ls "+sftpQuote(dir)+"\n")
}
