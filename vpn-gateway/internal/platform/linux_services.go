// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// The product's own unprivileged processes (SPEC §9). No process a user
// talks to runs as root: vgwd creates their sockets, starts them as their
// own users with the sockets handed over, and restarts them if they exit.
const (
	UserAPI = "vgw-api"
	UserWeb = "vgw-web"
	// UserCluster runs the cluster channel (SPEC §8.3), only on a gateway
	// that is forming or is in a cluster.
	UserCluster = "vgw-cluster"

	clusterSocket = "/run/roswell/cluster.sock"

	apiSocket = "/run/roswell/api.sock"
	// The API server's own directory, beside root's state directory and
	// not inside it: root's stays closed to every other user.
	apiState = "/var/lib/roswell-api"
)

// APIStateDir is where vgw-api keeps the account store.
func (l *Linux) APIStateDir() string { return l.path(apiState) }

// ClusterSocket is where vgw-cluster reaches vgwd: a socket of its own,
// on which vgwd answers the cluster channel's questions and nothing else.
func (l *Linux) ClusterSocket() string { return l.path(clusterSocket) }

// FIPS reports whether the operating system runs in FIPS mode.
func (l *Linux) FIPS() bool {
	b, err := os.ReadFile(l.path("/proc/sys/crypto/fips_enabled"))
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// OnlyUID returns a check for a socket that one user alone may use.
func (l *Linux) OnlyUID(uid uint32) func(net.Conn) error {
	return func(c net.Conn) error {
		got, err := l.PeerUID(c)
		if err != nil {
			return err
		}
		if got != uid {
			return fmt.Errorf("this process may not use this socket")
		}
		return nil
	}
}

// APISocket is where vgw-web and the command-line tool reach vgw-api.
func (l *Linux) APISocket() string { return l.path(apiSocket) }

// ServiceUser returns the IDs of one of the product's users, creating the
// user if it does not exist: a system account without a shell, a password
// or a home directory.
func (l *Linux) ServiceUser(ctx context.Context, name string) (uid, gid uint32, err error) {
	u, lerr := user.Lookup(name)
	if lerr != nil {
		if _, err := l.run(ctx, "useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
			"--shell", "/usr/sbin/nologin", "--user-group", name); err != nil {
			return 0, 0, fmt.Errorf("create user %s: %w", name, err)
		}
		if u, lerr = user.Lookup(name); lerr != nil {
			return 0, 0, lerr
		}
	}
	a, _ := strconv.ParseUint(u.Uid, 10, 32)
	b, _ := strconv.ParseUint(u.Gid, 10, 32)
	return uint32(a), uint32(b), nil
}

// ListenUnixFor opens a Unix socket that root and the members of one group
// may connect to, and nobody else.
func (l *Linux) ListenUnixFor(path string, gid uint32) (*net.UnixListener, error) {
	// The directory lets everyone through; each socket in it says who may
	// connect, and everything else in it is closed.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(path)
	old := unix.Umask(0o177)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	unix.Umask(old)
	if err != nil {
		return nil, err
	}
	// The socket file stays when the listener is closed in this process:
	// the process it is handed to keeps using it.
	ln.SetUnlinkOnClose(false)
	if err := os.Chown(path, 0, int(gid)); err != nil {
		return nil, err
	}
	return ln, os.Chmod(path, 0o660)
}

// OwnedDir makes a directory only one user can enter.
func (l *Linux) OwnedDir(path string, uid, gid uint32) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	if err := os.Chown(path, int(uid), int(gid)); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

// ChildCommand prepares one of the product's processes to run as its own
// user, with no supplementary groups beyond the ones given, and with the
// given open files as descriptors 3, 4, ... It inherits nothing else.
func (l *Linux) ChildCommand(argv, env []string, uid, gid uint32, groups []uint32, files []*os.File) *exec.Cmd {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.ExtraFiles = files
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: groups},
		Setsid:     true,
	}
	return cmd
}

// PeerUID asks the kernel which user is at the other end of a Unix socket
// connection. The caller cannot forge it (SPEC §9).
func (l *Linux) PeerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, fmt.Errorf("not a Unix socket connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}

// ListenManagement opens a TCP port that answers only on the management
// interface (SPEC §9). The socket is tied to the device, not to an
// address, so it keeps working when the interface's addresses change, and
// nothing arriving on another interface can reach it.
func (l *Linux) ListenManagement(ctx context.Context, mgmtPort string, tcpPort int) (*net.TCPListener, error) {
	// The socket is not tied to one device (D177): there may be several
	// management interfaces. It still answers only in the management
	// routing instance: with tcp_l3mdev_accept off (IsolateManagement), a
	// socket of the default instance never sees a connection that came in
	// on a port of a VRF, and the data ports are all in VRFs.
	_ = mgmtPort
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", fmt.Sprintf(":%d", tcpPort))
	if err != nil {
		return nil, err
	}
	return ln.(*net.TCPListener), nil
}
