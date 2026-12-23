// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"roswell-vpn-gateway/internal/safefile"
	"roswell-vpn-gateway/internal/watch"
)

// FRR on Linux. vgwd writes its whole configuration and starts it: the
// distribution's own start at boot is switched off, so that the routing
// daemon never runs before the routing instances exist (SPEC §2).
const (
	frrConf    = "etc/frr/frr.conf"
	vtyshConf  = "etc/frr/vtysh.conf"
	frrDaemons = "etc/frr/daemons"
	frrService = "frr.service"
	frrReload  = "/usr/lib/frr/frr-reload.py"
	// frrReloadLog is where frr-reload says what it did.
	frrReloadLog = "var/log/frr/frr-reload.log"
	frrFileMax   = "65536" // the default breaks BGP at about 500 Virtual Routers (D89)
	frrUserName  = "frr"
)

// commandEnv returns the environment of a command the gateway runs: env
// itself, but vtysh, and frr-reload, whose vtysh calls inherit its
// environment, get an empty VTYSH_HISTFILE (D334). vtysh then keeps no
// history: without it every call added its commands to root's
// /root/.history_frr (the status's calls too) and cut that
// file to 1000 lines through a temporary file beside it, which the
// reload's AppArmor profile refused.
func commandEnv(name string, env []string) []string {
	switch filepath.Base(name) {
	case "vtysh", filepath.Base(frrReload):
		return append(env[:len(env):len(env)], "VTYSH_HISTFILE=")
	}
	return env
}

// lookupFRRUser finds the routing daemon's user, who is given frr.conf;
// tests, which cannot give files away, replace it.
var lookupFRRUser = user.Lookup

// daemonOrderNote is the comment above the DAEMONS line that releases
// 1.9.2 to 1.10.0 put into FRR's daemons file (D338); it marks the line
// as the product's.
const daemonOrderNote = "# Roswell VPN Gateway: mgmtd starts before zebra, as from FRR 10.5 on (D338)."

// readFRR reads one of the routing daemon's own settings files. /etc/frr
// belongs to the routing daemon's user, who could put a link there to a
// file that only root reads: a link, or anything else that is no regular
// file with one name, is refused, not read (D361).
func (l *Linux) readFRR(name string) ([]byte, error) {
	path := l.path(name)
	b, err := safefile.Read(path)
	if errors.Is(err, fs.ErrNotExist) {
		if _, lerr := os.Lstat(path); lerr == nil {
			return nil, fmt.Errorf("/%s is not a regular file (it is possibly a link). The gateway does not read it. Remove it, and find out who put it there", name)
		}
	}
	return b, err
}

// writeFRR writes one of those files for root and the routing daemon's
// group alone: what was read in a directory of another user's is not given
// to everybody (D361). The content unchanged, only the mode is set.
func (l *Linux) writeFRR(name string, data []byte) error {
	gid := safefile.Keep
	if u, err := lookupFRRUser(frrUserName); err == nil {
		gid, _ = strconv.Atoi(u.Gid)
	}
	_, err := safefile.WriteIfChanged(l.path(name), data, 0o640, safefile.Keep, gid)
	return err
}

// closeReloadLog keeps frr-reload's log, and those the rotation put aside,
// from everybody but root and its group: each command is in it, with the
// password of a neighbor and the key of an area (D366). frr-reload makes the
// log readable by all when there is none, so it is made here first. The
// directory is the routing daemon's user's: no link is followed.
func (l *Linux) closeReloadLog() error {
	path := l.path(frrReloadLog)
	if _, err := os.Stat(filepath.Dir(path)); err != nil {
		return nil // nothing is logged there
	}
	var errs []error
	files, _ := filepath.Glob(path + "*")
	if !slices.Contains(files, path) {
		files = append(files, path)
	}
	for _, name := range files {
		flags := unix.O_WRONLY | unix.O_APPEND | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		if name == path {
			flags |= unix.O_CREAT
		}
		f, err := os.OpenFile(name, flags, 0o640)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		fi, err := f.Stat()
		if err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink == 1 && fi.Mode().IsRegular() && fi.Mode().Perm()&0o007 != 0 {
				err = f.Chmod(0o640)
			}
		}
		errs = append(errs, err, f.Close())
	}
	return errors.Join(errs...)
}

// daemonOn reports whether the routing daemon's settings start a daemon.
func (l *Linux) daemonOn(name string) bool {
	b, _ := l.readFRR(frrDaemons)
	return strings.Contains(string(b), "\n"+name+"=yes")
}

// dropDaemonOrder takes out of FRR's daemons file the DAEMONS line that
// releases 1.9.2 to 1.10.0 wrote there under daemonOrderNote, so that
// Debian 13's FRR 10.3, which starts zebra before mgmtd, started mgmtd
// first (D338). The product now requires an FRR that does so itself
// (10.7.1, D347); the line, which FRR's start script reads after its own
// list, would only hold FRR to the list of 10.3. Any other DAEMONS line
// is left alone. FRR reads the file when it starts: taking the line out
// needs no restart.
func (l *Linux) dropDaemonOrder() (bool, error) {
	b, err := l.readFRR(frrDaemons)
	if err != nil {
		return false, err
	}
	// The product's line is the one under its note; any other is left.
	var lines []string
	old := strings.Split(string(b), "\n")
	for i := 0; i < len(old); i++ {
		if old[i] == daemonOrderNote {
			if i+1 < len(old) && strings.HasPrefix(old[i+1], "DAEMONS=") {
				i++
			}
			continue
		}
		lines = append(lines, old[i])
	}
	next := strings.Join(lines, "\n")
	if next == string(b) {
		return false, nil
	}
	return true, l.writeFRR(frrDaemons, []byte(next))
}

// InstanceName implements Routing.
func (l *Linux) InstanceName(in Instance) string {
	name, _ := deviceOf(in)
	return name
}

// setDaemons makes the daemons file say what the product needs. Only the
// lines the product owns are touched.
func (l *Linux) setDaemons(want map[string]string) (bool, error) {
	b, err := l.readFRR(frrDaemons)
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(b), "\n")
	seen := map[string]bool{}
	changed := false
	for i, ln := range lines {
		k, _, ok := strings.Cut(strings.TrimSpace(ln), "=")
		if v, mine := want[k]; ok && mine {
			seen[k] = true
			if ln != k+"="+v {
				lines[i], changed = k+"="+v, true
			}
		}
	}
	for k, v := range want {
		if !seen[k] {
			lines = append(lines, k+"="+v)
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	return true, l.writeFRR(frrDaemons, []byte(strings.Join(lines, "\n")))
}

// VtyshConf returns vtysh.conf with root let in without PAM (D311). vtysh
// asks PAM to admit the user who runs it unless vtysh.conf names that user
// "nopassword"; under vgwd's confinement PAM's account check cannot run
// (it would need the password database), vtysh then refuses every command,
// and still exits with success, so that frr-reload changed nothing while a
// commit reported success. Root runs the routing daemon anyway: the line
// gives nothing away. The file's other lines are kept.
func VtyshConf(old string) string {
	const line = "username root nopassword"
	for _, l := range strings.Split(old, "\n") {
		if strings.TrimSpace(l) == line {
			return old
		}
	}
	if old != "" && !strings.HasSuffix(old, "\n") {
		old += "\n"
	}
	return old + "! The Roswell VPN Gateway runs vtysh as root without PAM (D311).\n" + line + "\n"
}

// refused reports whether vtysh, run by frr-reload, turned the commands
// away: frr-reload then exits with success all the same.
func refused(out string) bool {
	for _, s := range []string{"vtysh_pam:", "could not lookup user", "Not authorized"} {
		if strings.Contains(out, s) {
			return true
		}
	}
	return false
}

// hidden stands for a secret, as config.Redacted does.
const hidden = "********"

// routingSecret is a password or key as frr.conf has it, and as the routing
// daemon repeats it in what it says about a line.
var routingSecret = regexp.MustCompile(`\b(password|key-string|message-digest-key +\d+ +md5|authentication-key)( +)(\S+)`)

// hideRouting replaces the passwords and keys in lines of frr.conf.
func hideRouting(text string) string {
	return routingSecret.ReplaceAllString(text, "${1}${2}"+hidden)
}

// routingLine is routingSecret where a line may be anybody's: a word after
// "password" is the routing daemon's secret only in its own syntax (D365).
// "login: password accepted" is not.
var routingLine = regexp.MustCompile(`\b(neighbor +\S+ +password|key-string|message-digest-key +\d+ +md5|authentication-key|hash-algo +\S+ +key)( +)(\S+)`)

// journalHead is how a line of the journal begins, up to the message: the
// time, the host, and the name of the program.
var journalHead = regexp.MustCompile(`^\d{4}-\S+ \S+ ([^\s\[:]+)(?:\[\d+\])?: `)

// hideInJournal replaces the passwords and keys that the routing daemon
// repeats in what it says: in its own lines, and where a line of vgwd quotes
// it. A line of the audit record is left as it is, unless it is about the
// routing daemon: a commit that failed said there what frr-reload had said,
// in the releases before 1.12.
func hideInJournal(text string) string {
	lines := strings.SplitAfter(text, "\n")
	ours, quotes := false, true
	for i, ln := range lines {
		// A line without a head goes on with the one before.
		if h := journalHead.FindStringSubmatch(ln); h != nil {
			ours = h[1] == "vgwd" || strings.HasPrefix(h[1], "vgw-")
			msg := ln[len(h[0]):]
			audit := strings.HasPrefix(msg, "vgwd: audit: ") || strings.HasPrefix(msg, "vgwd: vgw-api: audit: ")
			quotes = !ours || !audit || strings.Contains(msg, "the routing daemon: ")
		}
		switch {
		case !ours:
			lines[i] = hideRouting(ln)
		case quotes:
			lines[i] = routingLine.ReplaceAllString(ln, "${1}${2}"+hidden)
		}
	}
	return strings.Join(lines, "")
}

// routingSecrets returns what hides the passwords and keys of these
// configurations in a text, wherever they stand in it.
func routingSecrets(confs ...string) func(string) string {
	var known []string
	for _, c := range confs {
		for _, m := range routingSecret.FindAllStringSubmatch(c, -1) {
			// One of a few characters would be found in any text.
			if len(m[3]) > 3 {
				known = append(known, m[3])
			}
		}
	}
	// The longest first: one may be the beginning of another.
	sort.Slice(known, func(i, j int) bool { return len(known[i]) > len(known[j]) })
	return func(text string) string {
		text = hideRouting(text)
		for _, s := range known {
			text = strings.ReplaceAll(text, s, hidden)
		}
		return text
	}
}

// ApplyRouting implements Routing.
func (l *Linux) ApplyRouting(ctx context.Context, conf string, use Protocols) (bool, error) {
	if err := l.closeReloadLog(); err != nil {
		log.Printf("the log of frr-reload: %v", err)
	}
	b, err := l.readFRR(vtyshConf)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("routing daemon settings: %w", err)
	}
	if err := l.writeFRR(vtyshConf, []byte(VtyshConf(string(b)))); err != nil {
		return false, fmt.Errorf("routing daemon settings: %w", err)
	}
	// Only the protocols in use run; static routes need none of them.
	// Switching one on or off restarts the routing daemon.
	yn := map[bool]string{true: "yes", false: "no"}
	daemonsChanged, err := l.setDaemons(map[string]string{
		"bgpd": yn[use.BGP], "ospfd": yn[use.OSPF], "ospf6d": yn[use.OSPF6], "bfdd": yn[use.BFD], "MAX_FDS": frrFileMax,
	})
	if err != nil {
		return false, fmt.Errorf("routing daemon settings: %w", err)
	}
	// The routing daemon's own SNMP module (D246), in the daemons of BGP
	// and OSPF, when SNMP is in use and the module is installed: loading
	// a module that is not there would keep a daemon from starting.
	snmp := use.SNMP && l.RoutingSNMP()
	modChanged, err := l.setRoutingSNMP(snmp)
	if err != nil {
		return false, fmt.Errorf("routing daemon settings: %w", err)
	}
	daemonsChanged = daemonsChanged || modChanged
	// The start order an earlier release wrote (D338) comes out (D347);
	// FRR reads the file at its next start, so this restarts nothing.
	if _, err := l.dropDaemonOrder(); err != nil {
		return false, fmt.Errorf("routing daemon settings: %w", err)
	}
	// The file an earlier release left readable by everybody is not any
	// more; its content stays, so nothing restarts for it (D361).
	if b, err = l.readFRR(frrDaemons); err == nil {
		err = l.writeFRR(frrDaemons, b)
	}
	if err != nil {
		return false, fmt.Errorf("routing daemon settings: %w", err)
	}
	if snmp {
		// Joins each daemon to the SNMP daemon as its sub-agent.
		conf += "!\nagentx\n"
	}
	// /etc/frr belongs to the routing daemon's user: the file is written
	// and given to that user without following a link it may have put
	// there (D293).
	path := l.path(frrConf)
	was, _ := l.readFRR(frrConf)
	uid, gid := safefile.Keep, safefile.Keep
	if u, err := lookupFRRUser(frrUserName); err == nil {
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
	}
	confChanged, err := safefile.WriteIfChanged(path, []byte(conf), 0o640, uid, gid)
	if err != nil {
		return false, err
	}
	// vgwd starts it and never enables or disables it (D315): the package
	// disables it when it is installed. The watchdog starts it again when it
	// is not running; watchfrr, the routing daemon's own watch, restarts
	// the part of it that hangs.
	if err := l.wantService(watch.Service{Unit: frrService}, true); err != nil {
		return false, err
	}
	_, activeErr := l.run(ctx, "systemctl", "is-active", "--quiet", frrService)
	switch {
	case activeErr != nil:
		if _, err := l.run(ctx, "systemctl", "start", frrService); err != nil {
			return false, fmt.Errorf("start the routing daemon: %w", err)
		}
		return true, nil
	case daemonsChanged:
		if _, err := l.run(ctx, "systemctl", "restart", frrService); err != nil {
			return false, fmt.Errorf("restart the routing daemon: %w", err)
		}
		return true, nil
	case confChanged:
		out, err := l.run(ctx, frrReload, "--reload", path)
		if err == nil && refused(string(out)) {
			err = errors.New("vtysh refused the commands")
		}
		if err != nil {
			// It prints the lines that were refused, and those of before that
			// it takes out: with their passwords and keys, which nobody is
			// shown (D363).
			hide := routingSecrets(string(was), conf)
			return false, fmt.Errorf("reload the routing daemon: %s: %s", hide(err.Error()), hide(strings.TrimSpace(string(out))))
		}
		return true, nil
	}
	return false, nil
}

// BGPSummary implements Routing.
func (l *Linux) BGPSummary(ctx context.Context) (string, error) {
	if !l.daemonOn("bgpd") {
		return "", nil
	}
	out, err := l.run(ctx, "vtysh", "-c", "show bgp vrf all summary json")
	if err != nil {
		return "", fmt.Errorf("the routing daemon does not answer: %s", strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// BGPNeighborRoutes implements Routing. Every word of the command is
// either one of a fixed set or made here from a parsed address; the
// instance name is the gateway's own.
func (l *Linux) BGPNeighborRoutes(ctx context.Context, instance, family string, neighbor netip.Addr, kind string) (string, error) {
	if (family != "ipv4" && family != "ipv6") || (kind != BGPAccepted && kind != BGPReceived && kind != BGPFiltered && kind != BGPSent && kind != BGPCounts) || !neighbor.IsValid() ||
		strings.ContainsAny(instance, " \t\n\"'") {
		return "", fmt.Errorf("not a BGP report: %s %s %s", instance, family, kind)
	}
	if !l.daemonOn("bgpd") {
		return "", nil
	}
	out, err := l.run(ctx, "vtysh", "-c", fmt.Sprintf("show bgp vrf %s %s unicast neighbors %s %s json", instance, family, neighbor.WithZone(""), kind))
	if err != nil {
		return "", fmt.Errorf("the routing daemon does not answer: %s", strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// RoutingTables implements Routing.
func (l *Linux) RoutingTables(ctx context.Context) (string, string, error) {
	v4, err := l.run(ctx, "vtysh", "-c", "show ip route vrf all json")
	if err != nil {
		return "", "", fmt.Errorf("the routing daemon does not answer: %s", strings.TrimSpace(string(v4)))
	}
	v6, err := l.run(ctx, "vtysh", "-c", "show ipv6 route vrf all json")
	if err != nil {
		return string(v4), "", fmt.Errorf("the routing daemon does not answer: %s", strings.TrimSpace(string(v6)))
	}
	return string(v4), string(v6), nil
}

// BFDPeers implements Routing.
func (l *Linux) BFDPeers(ctx context.Context) (string, error) {
	if !l.daemonOn("bfdd") {
		return "", nil
	}
	out, err := l.run(ctx, "vtysh", "-c", "show bfd peers json")
	if err != nil {
		return "", fmt.Errorf("the routing daemon does not answer: %s", strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// OSPFNeighbors implements Routing.
func (l *Linux) OSPFNeighbors(ctx context.Context) (string, string, error) {
	var v2, v3 string
	if l.daemonOn("ospfd") {
		out, err := l.run(ctx, "vtysh", "-c", "show ip ospf vrf all neighbor json")
		if err != nil {
			return "", "", fmt.Errorf("the routing daemon does not answer: %s", strings.TrimSpace(string(out)))
		}
		v2 = string(out)
	}
	if l.daemonOn("ospf6d") {
		out, err := l.run(ctx, "vtysh", "-c", "show ipv6 ospf6 vrf all neighbor json")
		if err != nil {
			return v2, "", fmt.Errorf("the routing daemon does not answer: %s", strings.TrimSpace(string(out)))
		}
		v3 = string(out)
	}
	return v2, v3, nil
}

// bgpAsk runs one BGP report; nothing when BGP does not run.
func (l *Linux) bgpAsk(ctx context.Context, command string) (string, error) {
	if !l.daemonOn("bgpd") {
		return "", nil
	}
	out, err := l.run(ctx, "vtysh", "-c", command)
	if err != nil {
		return "", fmt.Errorf("the routing daemon does not answer: %s", strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// BGPTable implements Routing. The instance name is the gateway's own.
func (l *Linux) BGPTable(ctx context.Context, instance, family string) (string, error) {
	if (family != "ipv4" && family != "ipv6") || strings.ContainsAny(instance, " \t\n\"'") {
		return "", fmt.Errorf("not a BGP report: %s %s", instance, family)
	}
	return l.bgpAsk(ctx, fmt.Sprintf("show bgp vrf %s %s unicast json", instance, family))
}

// BGPDetailRoutes implements Routing. The instance name is the gateway's own.
func (l *Linux) BGPDetailRoutes(ctx context.Context, instance, family string) (string, error) {
	if (family != "ipv4" && family != "ipv6") || strings.ContainsAny(instance, " \t\n\"'") {
		return "", fmt.Errorf("not a BGP report: %s %s", instance, family)
	}
	return l.bgpAsk(ctx, fmt.Sprintf("show bgp vrf %s %s detail-routes json", instance, family))
}

// BGPNeighborDetail implements Routing. The address is written here from
// a parsed one.
func (l *Linux) BGPNeighborDetail(ctx context.Context, instance string, neighbor netip.Addr) (string, error) {
	if !neighbor.IsValid() || strings.ContainsAny(instance, " \t\n\"'") {
		return "", fmt.Errorf("not a BGP report: %s", instance)
	}
	return l.bgpAsk(ctx, fmt.Sprintf("show bgp vrf %s neighbors %s json", instance, neighbor.WithZone("")))
}

// BGPClear implements Routing. Every word of the command is one of a fixed
// set or made here from a parsed address; the instance name is the
// gateway's own.
func (l *Linux) BGPClear(ctx context.Context, instance string, neighbor netip.Addr, what string) error {
	tail, ok := map[string]string{BGPClearIn: " soft in", BGPClearOut: " soft out", BGPClearSession: ""}[what]
	if !ok || !neighbor.IsValid() || strings.ContainsAny(instance, " \t\n\"'") {
		return fmt.Errorf("not a BGP action: %s %s", instance, what)
	}
	if !l.daemonOn("bgpd") {
		return fmt.Errorf("BGP is not running")
	}
	out, err := l.run(ctx, "vtysh", "-c", fmt.Sprintf("clear bgp vrf %s %s%s", instance, neighbor.WithZone(""), tail))
	if err != nil || strings.Contains(string(out), "%") {
		return fmt.Errorf("the routing daemon refused: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// OSPFReport implements Routing. Every word of the command is one of a
// fixed set; the instance name is the gateway's own.
func (l *Linux) OSPFReport(ctx context.Context, instance string, v3 bool, what string) (string, error) {
	tail, ok := map[string]string{OSPFInstance: "", OSPFNeighbor: " neighbor detail", OSPFInterface: " interface", OSPFDatabase: " database", OSPFRouteTable: " route"}[what]
	if !ok || strings.ContainsAny(instance, " \t\n\"'") {
		return "", fmt.Errorf("not an OSPF report: %s %s", instance, what)
	}
	daemon, command := "ospfd", "show ip ospf vrf "
	if v3 {
		daemon, command = "ospf6d", "show ipv6 ospf6 vrf "
		if what == OSPFNeighbor {
			tail = " neighbor"
		}
	}
	if !l.daemonOn(daemon) {
		return "", nil
	}
	out, err := l.run(ctx, "vtysh", "-c", command+instance+tail+" json")
	if err != nil {
		return "", fmt.Errorf("the routing daemon does not answer: %s", strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// frrSNMPDaemons are the daemons whose SNMP module is loaded.
var frrSNMPDaemons = []string{"bgpd", "ospfd", "ospf6d"}

const frrSNMPOption = "-M snmp"

// RoutingSNMP implements Routing: the module of the BGP daemon is there.
func (l *Linux) RoutingSNMP() bool {
	found, _ := filepath.Glob(l.path("/usr/lib/*/frr/modules/bgpd_snmp.so"))
	return len(found) > 0
}

// setRoutingSNMP puts the option that loads the SNMP module into the
// options of the BGP and OSPF daemons, or takes it out. The rest of each
// line stays as it is; a daemon without a line of options is left alone.
func (l *Linux) setRoutingSNMP(on bool) (bool, error) {
	b, err := l.readFRR(frrDaemons)
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(b), "\n")
	changed := false
	for i, ln := range lines {
		for _, d := range frrSNMPDaemons {
			head := d + "_options=\""
			if !strings.HasPrefix(ln, head) || !strings.HasSuffix(ln, "\"") {
				continue
			}
			opts := strings.TrimSuffix(strings.TrimPrefix(ln, head), "\"")
			opts = strings.TrimRight(strings.ReplaceAll(opts, frrSNMPOption, ""), " ")
			if on {
				opts += " " + frrSNMPOption
			}
			if next := head + opts + "\""; next != ln {
				lines[i], changed = next, true
			}
		}
	}
	if !changed {
		return false, nil
	}
	return true, l.writeFRR(frrDaemons, []byte(strings.Join(lines, "\n")))
}
