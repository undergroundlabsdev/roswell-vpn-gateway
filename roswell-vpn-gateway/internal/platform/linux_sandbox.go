// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The sandbox each process puts itself in (SPEC §9, D297): it does not
// depend on systemd or on AppArmor, which add their own on top.

// TCP says what a process may still do with TCP.
type TCP int

const (
	// TCPAny leaves TCP alone.
	TCPAny TCP = iota
	// TCPNoBind lets the process connect anywhere and listen on no port
	// of its own (a socket handed over is not affected).
	TCPNoBind
	// TCPConnectOnly lets it connect only to Sandbox.Connect, and listen
	// on no port of its own.
	TCPConnectOnly
	// TCPNone lets it neither connect nor listen.
	TCPNone
)

// Sandbox is what an unprivileged process may still do once it has
// confined itself.
type Sandbox struct {
	// Read are the directories and files it may read, beneath them; Write
	// those it may change as well. Nothing else on disk can be opened,
	// and no program can be run.
	Read, Write []string
	TCP         TCP
	Connect     []uint16 // with TCPConnectOnly
}

// SystemRead is what every process of the product reads: the system's
// settings, its libraries and data (time zones, CA certificates), the
// process's own entries in /proc, and the null and random devices.
var SystemRead = []string{"/etc", "/usr", "/proc/self", "/proc/sys", "/dev/null", "/dev/urandom"}

// confinedEnv marks the second start of a process: it confines itself,
// then starts its own program again so that every thread is in the
// sandbox (Landlock confines only the thread that asks, before 6.18).
const confinedEnv = "ROSWELL_CONFINED"

// Confine puts an unprivileged process in its sandbox (SPEC §9): files
// it creates are its own alone, it can gain no privilege, it leaves no
// core dump and cannot be debugged by its user; Landlock limits what it
// can open and run and which TCP ports it can use, and seccomp keeps it
// from system calls it has no use for. The process starts again once,
// confined; what was handed over on descriptors 3 and up is kept. It
// returns what it applied, in words for the log.
func (l *Linux) Confine(sb Sandbox) (string, error) {
	if os.Getenv(confinedEnv) == "1" {
		os.Unsetenv(confinedEnv)
		// Not dumpable is undone by a new program; the rest carries over.
		if err := l.ProtectProcess(); err != nil {
			return "", err
		}
		return checkConfined()
	}
	unix.Umask(0o077)
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return "", fmt.Errorf("no-new-privileges: %w", err)
	}
	if err := l.ProtectProcess(); err != nil {
		return "", err
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("own program: %w", err)
	}
	runtime.LockOSThread() // the thread that is confined is the one that starts the program again
	abi, err := landlock(sb, exe)
	if err != nil {
		return "", fmt.Errorf("landlock: %w", err)
	}
	if err := installSeccomp(unprivilegedFilter()); err != nil {
		return "", fmt.Errorf("seccomp: %w", err)
	}
	if abi == 0 {
		// Nothing thread by thread to carry over: seccomp covers every
		// thread already.
		runtime.UnlockOSThread()
		return "seccomp; Landlock is not available in this kernel", nil
	}
	env := append(os.Environ(), confinedEnv+"=1")
	return "", syscall.Exec(exe, os.Args, env)
}

// checkConfined reports the sandbox a process is in, from the kernel.
func checkConfined() (string, error) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return "", err
	}
	field := func(name string) string {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, name+":"); ok {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	if field("NoNewPrivs") != "1" || field("Seccomp") != "2" {
		return "", errors.New("the process started as confined, but the kernel shows that it is not confined")
	}
	return fmt.Sprintf("Landlock ABI %d, seccomp", landlockABI()), nil
}

// ---- Landlock ---------------------------------------------------------------------

func landlockABI() int {
	r, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if e != 0 {
		return 0
	}
	return int(r)
}

// Rights on files, as opposed to directories (Landlock refuses the others
// on a file).
const fileRights = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
	unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV

// fsRights is every right on the file system this kernel knows.
func fsRights(abi int) uint64 {
	r := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM)
	if abi >= 2 {
		r |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		r |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		r |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	return r
}

// landlock confines the calling thread to sb, and to running exe and the
// program that loads it. It returns the ABI used; 0: not available.
func landlock(sb Sandbox, exe string) (int, error) {
	abi := landlockABI()
	if abi == 0 {
		return 0, nil
	}
	all := fsRights(abi)
	read := uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR)
	write := all &^ (unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_SYM | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV)
	attr := unix.LandlockRulesetAttr{Handled_access_fs: all}
	if abi >= 4 && sb.TCP != TCPAny {
		attr.Handled_access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP
		if sb.TCP != TCPNoBind {
			attr.Handled_access_net |= unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
		}
	}
	if abi >= 6 {
		// No abstract Unix socket and no signal outside the sandbox.
		attr.Scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	// The size of the attributes this kernel knows: the later fields are
	// left out for an older one.
	size := unsafe.Sizeof(attr.Handled_access_fs)
	switch {
	case abi >= 6:
		size = unsafe.Offsetof(attr.Scoped) + unsafe.Sizeof(attr.Scoped)
	case abi >= 4:
		size = unsafe.Offsetof(attr.Handled_access_net) + unsafe.Sizeof(attr.Handled_access_net)
	}
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), size, 0)
	if e != 0 {
		return 0, fmt.Errorf("ruleset: %w", e)
	}
	ruleset := int(fd)
	defer unix.Close(ruleset)

	add := func(path string, rights uint64) error {
		f, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			return nil // what this machine does not have needs no rule
		}
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		defer unix.Close(f)
		var st unix.Stat_t
		if err := unix.Fstat(f, &st); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			rights &= fileRights
		}
		rule := unix.LandlockPathBeneathAttr{Allowed_access: rights & all, Parent_fd: int32(f)}
		if _, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset), unix.LANDLOCK_RULE_PATH_BENEATH,
			uintptr(unsafe.Pointer(&rule)), 0, 0, 0); e != 0 {
			return fmt.Errorf("%s: %w", path, e)
		}
		return nil
	}
	for _, p := range sb.Read {
		if err := add(p, read); err != nil {
			return 0, err
		}
	}
	for _, p := range sb.Write {
		if err := add(p, write); err != nil {
			return 0, err
		}
	}
	// Its own program, once more, and the program that loads it.
	for _, p := range append([]string{exe}, interpreter(exe)...) {
		if err := add(p, unix.LANDLOCK_ACCESS_FS_EXECUTE|unix.LANDLOCK_ACCESS_FS_READ_FILE); err != nil {
			return 0, err
		}
	}
	if attr.Handled_access_net&unix.LANDLOCK_ACCESS_NET_CONNECT_TCP != 0 && sb.TCP == TCPConnectOnly {
		for _, port := range sb.Connect {
			rule := landlockNetPort{allowed: unix.LANDLOCK_ACCESS_NET_CONNECT_TCP, port: uint64(port)}
			if _, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset), landlockRuleNetPort,
				uintptr(unsafe.Pointer(&rule)), 0, 0, 0); e != 0 {
				return 0, fmt.Errorf("port %d: %w", port, e)
			}
		}
	}
	if _, _, e := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(ruleset), 0, 0); e != 0 {
		return 0, fmt.Errorf("restrict: %w", e)
	}
	return abi, nil
}

// struct landlock_net_port_attr and LANDLOCK_RULE_NET_PORT of the
// kernel's interface, which golang.org/x/sys does not have.
type landlockNetPort struct{ allowed, port uint64 }

const landlockRuleNetPort = 2

// interpreter is the program that loads exe, when it is linked against
// shared libraries (vgw-api, for SQLite), as the kernel finds it.
func interpreter(exe string) []string {
	f, err := elf.Open(exe)
	if err != nil {
		return nil
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type != elf.PT_INTERP {
			continue
		}
		b := make([]byte, p.Filesz)
		if _, err := p.ReadAt(b, 0); err != nil {
			return nil
		}
		path := string(bytes.TrimRight(b, "\x00"))
		if real, err := filepath.EvalSymlinks(path); err == nil {
			return []string{path, real}
		}
		return []string{path}
	}
	return nil
}

// ---- vgwd ---------------------------------------------------------------------------

// RootKeeps are the capabilities vgwd keeps, for itself and every program
// it runs (D297): the network (ip, nft, the routing daemon's shell, ping,
// traceroute, tcpdump), the files it writes for the daemons and owns for
// their users, starting processes as other users, the routing instance of
// a troubleshooting tool (ip vrf exec: SYS_ADMIN and BPF), giving
// encrypted swap back at an undo (cryptsetup locks its memory, swapoff;
// systemd opens it at boot, D327), the package lists (apt-get).
// Everything else (loading kernel modules, raw I/O, the clock, rebooting,
// changing the mandatory access control) is out of reach of vgwd and of
// anything it starts.
var RootKeeps = []uintptr{
	unix.CAP_CHOWN, unix.CAP_DAC_OVERRIDE, unix.CAP_DAC_READ_SEARCH, unix.CAP_FOWNER, unix.CAP_FSETID,
	unix.CAP_KILL, unix.CAP_SETGID, unix.CAP_SETUID, unix.CAP_SETPCAP, unix.CAP_NET_BIND_SERVICE,
	unix.CAP_NET_ADMIN, unix.CAP_NET_RAW, unix.CAP_IPC_LOCK, unix.CAP_SYS_ADMIN, unix.CAP_SYS_RESOURCE,
	unix.CAP_MKNOD, unix.CAP_AUDIT_WRITE, unix.CAP_BPF,
	// Setting kernel.yama.ptrace_scope (D98) takes SYS_PTRACE; seccomp
	// refuses ptrace itself, and AppArmor lets vgwd read other processes
	// and no more.
	unix.CAP_SYS_PTRACE,
}

// ConfineRoot puts vgwd in its sandbox (SPEC §9): the capabilities of
// RootKeeps and no others, for it and everything it runs, and a seccomp
// filter against the system calls nothing of the product uses. Programs
// vgwd runs inherit both.
func (l *Linux) ConfineRoot() (string, error) {
	last := capLast()
	keep := map[uintptr]bool{}
	for _, c := range RootKeeps {
		keep[c] = true
	}
	var dropped []string
	for c := uintptr(0); c <= last; c++ {
		if keep[c] {
			continue
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
			return "", fmt.Errorf("capability %d: %w", c, err)
		}
		dropped = append(dropped, strconv.Itoa(int(c)))
	}
	// The process's own sets, to what is kept.
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return "", fmt.Errorf("capabilities: %w", err)
	}
	var mask [2]uint32
	for c := range keep {
		mask[c/32] |= 1 << (c % 32)
	}
	for i := range data {
		data[i].Effective &= mask[i]
		data[i].Permitted &= mask[i]
		data[i].Inheritable &= mask[i]
	}
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return "", fmt.Errorf("capabilities: %w", err)
	}
	if err := installSeccomp(rootFilter()); err != nil {
		return "", fmt.Errorf("seccomp: %w", err)
	}
	return fmt.Sprintf("%d capabilities kept, %d dropped; seccomp", len(keep), len(dropped)), nil
}

func capLast() uintptr {
	b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			return uintptr(n)
		}
	}
	return unix.CAP_LAST_CAP
}
