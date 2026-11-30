// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The sandbox is tried for real, in a child process: the test program is
// started again with an environment that makes one of the tests below
// confine itself and report what it can still do (D297).

const childEnv = "ROSWELL_SANDBOX_TEST"

func runChild(t *testing.T, test string, env ...string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^"+test+"$", "-test.v")
	cmd.Env = append(os.Environ(), append(env, childEnv+"=1")...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	return string(out)
}

func TestSandbox(t *testing.T) {
	if landlockABI() < 4 {
		t.Skip("this kernel has no Landlock with TCP rules")
	}
	dir := t.TempDir()
	for _, d := range []string{"r", "w", "other"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, d, "f"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	allowed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer allowed.Close()
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freeAddr := free.Addr().String()
	free.Close()
	out := runChild(t, "TestSandboxChild", "SB_DIR="+dir, "SB_FREE="+freeAddr,
		"SB_ALLOWED="+allowed.Addr().String(), "SB_OTHER="+other.Addr().String())
	for _, want := range []string{
		"confined: Landlock ABI",
		"write in w: ok",
		"write in r: refused",
		"read in r: ok",
		"read in other: refused",
		"run a program: refused",
		"connect to the allowed port: ok",
		"connect to another port: refused",
		"listen: refused",
		"user namespace: refused",
		"no new privileges: 1, seccomp: 2",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestSandboxChild(t *testing.T) {
	if os.Getenv(childEnv) == "" {
		t.Skip("run by TestSandbox")
	}
	dir := os.Getenv("SB_DIR")
	_, p, _ := net.SplitHostPort(os.Getenv("SB_ALLOWED"))
	port, _ := strconv.Atoi(p)
	l := &Linux{}
	desc, err := l.Confine(Sandbox{
		Read:    append([]string{filepath.Join(dir, "r")}, SystemRead...),
		Write:   []string{filepath.Join(dir, "w")},
		TCP:     TCPConnectOnly,
		Connect: []uint16{uint16(port)},
	})
	if err != nil {
		t.Fatal(err)
	}
	say := func(what string, err error) {
		switch {
		case err == nil:
			fmt.Printf("%s: ok\n", what)
		case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
			fmt.Printf("%s: refused\n", what)
		default:
			fmt.Printf("%s: %v\n", what, err)
		}
	}
	fmt.Printf("confined: %s\n", desc)
	say("write in w", os.WriteFile(filepath.Join(dir, "w", "new"), []byte("x"), 0o600))
	say("write in r", os.WriteFile(filepath.Join(dir, "r", "new"), []byte("x"), 0o600))
	_, err = os.ReadFile(filepath.Join(dir, "r", "f"))
	say("read in r", err)
	_, err = os.ReadFile(filepath.Join(dir, "other", "f"))
	say("read in other", err)
	say("run a program", exec.Command("/bin/true").Run())
	c, err := net.Dial("tcp", os.Getenv("SB_ALLOWED"))
	if err == nil {
		c.Close()
	}
	say("connect to the allowed port", err)
	c, err = net.Dial("tcp", os.Getenv("SB_OTHER"))
	if err == nil {
		c.Close()
	}
	say("connect to another port", err)
	// A port of its own choosing. Go listens with Multipath TCP, which
	// Landlock does not limit before 6.13: the filter makes it use TCP.
	ln, err := net.Listen("tcp", os.Getenv("SB_FREE"))
	if err == nil {
		ln.Close()
	}
	say("listen", err)
	say("user namespace", unix.Unshare(unix.CLONE_NEWUSER))
	b, _ := os.ReadFile("/proc/self/status")
	var nnp, sc string
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "NoNewPrivs:"); ok {
			nnp = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "Seccomp:"); ok {
			sc = strings.TrimSpace(v)
		}
	}
	fmt.Printf("no new privileges: %s, seccomp: %s\n", nnp, sc)
}

// vgwd's filter keeps what vgwd needs: starting programs (Go uses clone3
// for that), and refuses namespaces and mounting to them as well.
func TestRootFilter(t *testing.T) {
	out := runChild(t, "TestRootFilterChild")
	for _, want := range []string{"run a program: ok", "user namespace: refused", "the child's user namespace: refused", "mount: refused"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRootFilterChild(t *testing.T) {
	if os.Getenv(childEnv) == "" {
		t.Skip("run by TestRootFilter")
	}
	// Without root, the filter needs no new privileges first.
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := installSeccomp(rootFilter()); err != nil {
		t.Fatal(err)
	}
	say := func(what string, err error) {
		if err == nil {
			fmt.Printf("%s: ok\n", what)
		} else if errors.Is(err, unix.EPERM) {
			fmt.Printf("%s: refused\n", what)
		} else {
			fmt.Printf("%s: %v\n", what, err)
		}
	}
	say("run a program", exec.Command("/bin/true").Run())
	say("user namespace", unix.Unshare(unix.CLONE_NEWUSER))
	// A program it runs has the filter too.
	out, _ := exec.Command("/usr/bin/unshare", "--user", "/bin/true").CombinedOutput()
	if strings.Contains(string(out), "Operation not permitted") {
		fmt.Println("the child's user namespace: refused")
	} else {
		fmt.Printf("the child's user namespace: %q\n", out)
	}
	say("mount", unix.Mount("none", "/tmp", "tmpfs", 0, ""))
}

// The filter is valid classic BPF: every jump lands inside the program,
// and the last three instructions are the three answers.
func TestFilterProgram(t *testing.T) {
	for name, f := range map[string]filter{"unprivileged": unprivilegedFilter(), "root": rootFilter()} {
		p := f.program()
		for i, ins := range p {
			if ins.Code&0x07 == unix.BPF_JMP && (i+1+int(ins.Jt) >= len(p) || i+1+int(ins.Jf) >= len(p)) {
				t.Errorf("%s: instruction %d jumps outside the program", name, i)
			}
		}
		n := len(p)
		for i, want := range []uint32{unix.SECCOMP_RET_ALLOW, unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM),
			unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS), unix.SECCOMP_RET_ERRNO | uint32(unix.EPROTONOSUPPORT)} {
			if p[n-4+i].Code != unix.BPF_RET|unix.BPF_K || p[n-4+i].K != want {
				t.Errorf("%s: answer %d is not at the end", name, i)
			}
		}
	}
}

// vgwd's service bounds it to the capabilities vgwd keeps itself: the
// two lists are one.
func TestTheServiceKeepsWhatVgwdKeeps(t *testing.T) {
	byName := map[string]uintptr{
		"CAP_CHOWN": unix.CAP_CHOWN, "CAP_DAC_OVERRIDE": unix.CAP_DAC_OVERRIDE, "CAP_DAC_READ_SEARCH": unix.CAP_DAC_READ_SEARCH,
		"CAP_FOWNER": unix.CAP_FOWNER, "CAP_FSETID": unix.CAP_FSETID, "CAP_KILL": unix.CAP_KILL, "CAP_SETGID": unix.CAP_SETGID,
		"CAP_SETUID": unix.CAP_SETUID, "CAP_SETPCAP": unix.CAP_SETPCAP, "CAP_NET_BIND_SERVICE": unix.CAP_NET_BIND_SERVICE,
		"CAP_NET_ADMIN": unix.CAP_NET_ADMIN, "CAP_NET_RAW": unix.CAP_NET_RAW, "CAP_IPC_LOCK": unix.CAP_IPC_LOCK,
		"CAP_SYS_ADMIN": unix.CAP_SYS_ADMIN, "CAP_SYS_RESOURCE": unix.CAP_SYS_RESOURCE, "CAP_MKNOD": unix.CAP_MKNOD,
		"CAP_AUDIT_WRITE": unix.CAP_AUDIT_WRITE, "CAP_BPF": unix.CAP_BPF, "CAP_SYS_PTRACE": unix.CAP_SYS_PTRACE,
	}
	got := map[uintptr]bool{}
	for _, n := range strings.Fields(rootCapNames) {
		c, ok := byName[n]
		if !ok {
			t.Fatalf("%s: not a capability this test knows", n)
		}
		got[c] = true
	}
	want := map[uintptr]bool{}
	for _, c := range RootKeeps {
		want[c] = true
	}
	if len(got) != len(want) {
		t.Fatalf("the service keeps %d capabilities, vgwd %d", len(got), len(want))
	}
	for c := range want {
		if !got[c] {
			t.Errorf("vgwd keeps capability %d, the service does not", c)
		}
	}
	if !strings.Contains(string(unitText("/usr/sbin/vgwd")), "CapabilityBoundingSet="+rootCapNames+"\n") {
		t.Error("the service has not the bounding set")
	}
}
