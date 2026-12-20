// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The seccomp filters (SPEC §9, D297). They name what is refused rather
// than what is allowed: a list of everything the Go runtime, SQLite and
// the programs vgwd runs call would break with each new release of any of
// them, while what is refused here is what nothing of the product uses and
// what an attacker reaches for (loading kernel code, mounting, namespaces,
// tracing other processes, the kernel's most often attacked interfaces).
// A refused call fails with EPERM; a program for another architecture is
// stopped.

// filter is a seccomp filter: the calls refused, and those that are
// answered as if the kernel did not have them (so that the C library
// falls back to the older call, which can be checked).
type filter struct {
	refuse, absent []uintptr
	// noNamespaces refuses a clone that makes namespaces.
	noNamespaces bool
	// noMPTCP answers a Multipath TCP socket as a kernel without it does:
	// Go then uses TCP. Landlock limits TCP and, before Linux 6.13, not
	// Multipath TCP, which Go uses by default to listen.
	noMPTCP bool
}

// Refused for every process of the product, vgwd and what it runs
// included.
func commonRefused() []uintptr {
	return append([]uintptr{
		unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD, unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE,
		unix.SYS_REBOOT, unix.SYS_ACCT, unix.SYS_QUOTACTL, unix.SYS_QUOTACTL_FD,
		unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT, unix.SYS_MOVE_MOUNT, unix.SYS_OPEN_TREE,
		unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_FSPICK, unix.SYS_MOUNT_SETATTR,
		unix.SYS_UNSHARE, unix.SYS_SETNS,
		unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_GETFD, unix.SYS_KCMP,
		unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD,
		unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
		unix.SYS_OPEN_BY_HANDLE_AT,
		unix.SYS_SETTIMEOFDAY, unix.SYS_CLOCK_SETTIME, unix.SYS_CLOCK_ADJTIME,
		unix.SYS_SETHOSTNAME, unix.SYS_SETDOMAINNAME,
	}, archRefused...)
}

// unprivilegedFilter is for vgw-api, vgw-web and vgw-cluster, which run
// no program: also no BPF, no key rings, no swap, no kernel log, no
// clock adjustment, no personality, and threads only through clone.
func unprivilegedFilter() filter {
	return filter{
		refuse: append(commonRefused(),
			unix.SYS_BPF, unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
			unix.SYS_SWAPON, unix.SYS_SWAPOFF, unix.SYS_SYSLOG, unix.SYS_ADJTIMEX, unix.SYS_PERSONALITY,
			unix.SYS_NAME_TO_HANDLE_AT),
		absent:       []uintptr{unix.SYS_CLONE3},
		noNamespaces: true,
		noMPTCP:      true,
	}
}

// rootFilter is for vgwd and the programs it runs. They keep BPF (ip vrf
// exec), the key rings and swap (cryptsetup, swapoff: an undo gives
// encrypted swap back), and clone3, which Go uses to start a program.
func rootFilter() filter {
	return filter{refuse: commonRefused(), noNamespaces: true}
}

// The namespace flags of clone.
const cloneNamespaces = unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
	unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET

// Offsets in struct seccomp_data.
const (
	offNr   = 0
	offArch = 4
	offArg0 = 16 // the low half, on a little-endian machine
	offArg2 = 32

	ipprotoMPTCP = 262
)

// program is the filter as classic BPF.
func (f filter) program() []unix.SockFilter {
	type jump struct {
		at          int
		target, not string // where it goes if true; if false ("": on)
	}
	var prog []unix.SockFilter
	var jumps []jump
	stmt := func(code uint16, k uint32) { prog = append(prog, unix.SockFilter{Code: code, K: k}) }
	// A conditional jump to a label if true, on to the next if false.
	jumpTo := func(code uint16, k uint32, label string) {
		jumps = append(jumps, jump{at: len(prog), target: label})
		prog = append(prog, unix.SockFilter{Code: code, K: k})
	}
	stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, offArch)
	prog = append(prog, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: auditArch, Jt: 1})
	stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_KILL_PROCESS)
	stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, offNr)
	if syscallBit != 0 {
		// Another call table of the same architecture (x32): refused whole.
		jumpTo(unix.BPF_JMP|unix.BPF_JGE|unix.BPF_K, syscallBit, "refuse")
	}
	for _, nr := range f.refuse {
		jumpTo(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, uint32(nr), "refuse")
	}
	for _, nr := range f.absent {
		jumpTo(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, uint32(nr), "absent")
	}
	if f.noMPTCP {
		// Not socket: on to the next check. Socket: no protocol 262.
		prog = append(prog, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.SYS_SOCKET, Jf: 2})
		stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, offArg2)
		jumps = append(jumps, jump{at: len(prog), target: "noproto", not: "allow"})
		prog = append(prog, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: ipprotoMPTCP})
	}
	if f.noNamespaces {
		// Not clone: allowed. Clone: refused if it makes a namespace.
		prog = append(prog, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.SYS_CLONE, Jf: 2})
		stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, offArg0)
		jumpTo(unix.BPF_JMP|unix.BPF_JSET|unix.BPF_K, cloneNamespaces, "refuse")
	}
	labels := map[string]int{}
	labels["allow"] = len(prog)
	stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ALLOW)
	labels["refuse"] = len(prog)
	stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))
	labels["absent"] = len(prog)
	stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS))
	labels["noproto"] = len(prog)
	stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPROTONOSUPPORT))
	offset := func(at int, label string) uint8 {
		off := labels[label] - at - 1
		if off > 255 {
			panic("seccomp filter too long for a jump")
		}
		return uint8(off)
	}
	for _, j := range jumps {
		prog[j.at].Jt = offset(j.at, j.target)
		if j.not != "" {
			prog[j.at].Jf = offset(j.at, j.not)
		}
	}
	return prog
}

// installSeccomp puts the filter on every thread of the process; the
// programs it runs inherit it.
func installSeccomp(f filter) error {
	if auditArch == 0 {
		return nil // an architecture without a filter of its own
	}
	prog := f.program()
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	r, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog)))
	if e != 0 {
		return e
	}
	if r != 0 {
		return fmt.Errorf("thread %d could not take the filter", r)
	}
	return nil
}
