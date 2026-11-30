// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"roswell-vpn-gateway/internal/safefile"
	"roswell-vpn-gateway/internal/watch"
)

// FRR on Linux. vgwd writes its whole configuration and starts it: the
// distribution's own start at boot is switched off, so that the routing
// daemon never runs before the routing instances exist (SPEC §2).
const (
	frrConf     = "etc/frr/frr.conf"
	vtyshConf   = "etc/frr/vtysh.conf"
	frrDaemons  = "etc/frr/daemons"
	frrService  = "frr.service"
	frrReload   = "/usr/lib/frr/frr-reload.py"
	frrFileMax  = "65536" // the default breaks BGP at about 500 Virtual Routers (D89)
	frrUserName = "frr"
)

// InstanceName implements Routing.
func (l *Linux) InstanceName(in Instance) string {
	name, _ := deviceOf(in)
	return name
}

// setDaemons makes the daemons file say what the product needs. Only the
// lines the product owns are touched.
func (l *Linux) setDaemons(want map[string]string) (bool, error) {
	path := l.path(frrDaemons)
	b, err := os.ReadFile(path)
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
	return true, writeIfChanged(path, []byte(strings.Join(lines, "\n")), 0o644)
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

// ApplyRouting implements Routing.
func (l *Linux) ApplyRouting(ctx context.Context, conf string, use Protocols) (bool, error) {
	vpath := l.path(vtyshConf)
	if b, err := os.ReadFile(vpath); err == nil || errors.Is(err, fs.ErrNotExist) {
		if err := writeIfChanged(vpath, []byte(VtyshConf(string(b))), 0o644); err != nil {
			return false, fmt.Errorf("routing daemon settings: %w", err)
		}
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
	if snmp {
		// Joins each daemon to the SNMP daemon as its sub-agent.
		conf += "!\nagentx\n"
	}
	// /etc/frr belongs to the routing daemon's user: the file is written
	// and given to that user without following a link it may have put
	// there (D293).
	path := l.path(frrConf)
	uid, gid := safefile.Keep, safefile.Keep
	if u, err := user.Lookup(frrUserName); err == nil {
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
	}
	confChanged, err := safefile.WriteIfChanged(path, []byte(conf), 0o640, uid, gid)
	if err != nil {
		return false, err
	}
	// vgwd starts it and never enables or disables it (D315): the package
	// disables it when it is installed. The watch starts it again when it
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
			err = errors.New("vtysh turned the commands away")
		}
		if err != nil {
			return false, fmt.Errorf("reload the routing daemon: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return true, nil
	}
	return false, nil
}

// BGPSummary implements Routing.
func (l *Linux) BGPSummary(ctx context.Context) (string, error) {
	b, _ := os.ReadFile(l.path(frrDaemons))
	if !strings.Contains(string(b), "\nbgpd=yes") {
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
	b, _ := os.ReadFile(l.path(frrDaemons))
	if !strings.Contains(string(b), "\nbgpd=yes") {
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
	b, _ := os.ReadFile(l.path(frrDaemons))
	if !strings.Contains(string(b), "\nbfdd=yes") {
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
	b, _ := os.ReadFile(l.path(frrDaemons))
	var v2, v3 string
	if strings.Contains(string(b), "\nospfd=yes") {
		out, err := l.run(ctx, "vtysh", "-c", "show ip ospf vrf all neighbor json")
		if err != nil {
			return "", "", fmt.Errorf("the routing daemon does not answer: %s", strings.TrimSpace(string(out)))
		}
		v2 = string(out)
	}
	if strings.Contains(string(b), "\nospf6d=yes") {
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
	b, _ := os.ReadFile(l.path(frrDaemons))
	if !strings.Contains(string(b), "\nbgpd=yes") {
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
	b, _ := os.ReadFile(l.path(frrDaemons))
	if !strings.Contains(string(b), "\nbgpd=yes") {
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
	b, _ := os.ReadFile(l.path(frrDaemons))
	if !strings.Contains(string(b), "\n"+daemon+"=yes") {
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
	path := l.path(frrDaemons)
	b, err := os.ReadFile(path)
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
	return true, writeIfChanged(path, []byte(strings.Join(lines, "\n")), 0o644)
}
