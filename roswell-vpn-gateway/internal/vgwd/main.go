// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package vgwd is the apply daemon, the only product process that runs
// as root (SPEC §9). At every start it makes the machine match the
// running configuration, before anything else runs, because no network
// configuration file exists for data ports (D14). It starts and supervises the IKE daemons, and answers
// the command-line tool on a socket only root can open.
package vgwd

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"roswell-vpn-gateway/internal/alerts"
	"roswell-vpn-gateway/internal/assetstore"
	"roswell-vpn-gateway/internal/backup"
	"roswell-vpn-gateway/internal/cfgstore"
	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/complete"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/confirm"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/engine"
	"roswell-vpn-gateway/internal/filterrender"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/localzone"
	"roswell-vpn-gateway/internal/pkistore"
	"roswell-vpn-gateway/internal/pkisync"
	"roswell-vpn-gateway/internal/plain"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/resolve"
	"roswell-vpn-gateway/internal/supervise"
	"roswell-vpn-gateway/internal/trial"
	"roswell-vpn-gateway/internal/watch"
)

var version = "dev"

type daemon struct {
	// updates is what the operating system says is waiting (D287).
	updates updates
	// osup installs them, and decides when (D374).
	osup  osUpdates
	lx    *platform.Linux
	store *cfgstore.Store
	eng   *engine.Engine
	pki   *pkistore.Store
	// pkiSync is the same PKI as a whole, for the other member (SPEC §8.2).
	pkiSync *pkisync.Store
	// assets are the pictures of the login page, named by their content (D241).
	assets *assetstore.Store
	// accounts carries the admin accounts to and from the other member.
	accounts *accountsSync
	names    *resolve.Cache
	// keeper looks the peer host names up again in the background (D332).
	keeper *resolve.Keeper
	ctx    context.Context
	// mu makes commits, start-up and the periodic name check take turns.
	mu sync.Mutex
	// ikeRuns: each IKE daemon's run as the last apply left it (D315),
	// under ikeMu: an apply of the cluster's may run beside watchIKE.
	ikeMu   sync.Mutex
	ikeRuns map[string]string
	// cluster is this gateway's part in a cluster, if any (SPEC §8).
	cluster *clusterCtl
	// web is what the web server was given (D346).
	web *webState
	// alerts decides and sends the alerts (D375).
	alerts *alerts.Alerter
}

// ResolveInterval is how often peer host names are looked up again (D110).
const ResolveInterval = 5 * time.Minute

// wants lists the peer host names a configuration needs resolved.
func wants(c *config.Config) []resolve.Want {
	var out []resolve.Want
	for i := range c.VPNConnections {
		v := &c.VPNConnections[i]
		local, err := netip.ParseAddr(v.LocalAddress)
		if !v.IsEnabled() || err != nil {
			continue
		}
		for _, peer := range c.Peers(v) {
			if config.IsHostName(peer) {
				out = append(out, resolve.Want{Host: peer, V4: local.Is4()})
			}
		}
	}
	return out
}

// apply resolves the peer host names of a configuration, then makes the
// machine match it. The lookups take resolve.Foreground at most (D332): a
// name without an answer keeps its last known address, and the background
// tries it again at once.
func (d *daemon) apply(c *config.Config, st *localstate.State) ([]string, error) {
	_, failed := d.names.Refresh(d.ctx, wants(c), resolve.Foreground)
	report, err := d.eng.Apply(d.ctx, c, st)
	d.noteIKE()
	d.refreshWeb(c)
	for _, h := range failed {
		report = append(report, fmt.Sprintf("peer host name %s did not resolve. If the gateway has a last known address for it, the gateway uses that address", h))
	}
	if len(failed) > 0 && d.keeper != nil {
		d.keeper.Soon()
	}
	return report, err
}

// applyAtStart makes the machine match the running configuration at a
// start without asking a name server (D332): a peer host name takes the
// address kept from the last run, and one never resolved waits. The names
// are looked up in the background once the control socket is open, and
// the configuration is applied again if an address changed. With the name
// servers unreachable a start took over 40 seconds, and the watchdog
// restarted vgwd in the middle of it.
func (d *daemon) applyAtStart(c *config.Config, st *localstate.State) ([]string, error) {
	report, err := d.eng.Apply(d.ctx, c, st)
	d.noteIKE()
	d.refreshWeb(c)
	for _, h := range d.names.Unknown(wants(c)) {
		report = append(report, fmt.Sprintf("peer host name %s has no known address yet. Its VPN Connection waits until the name resolves. The gateway looks up the name in the background", h))
	}
	return report, err
}

// runningWants lists the peer host names of the running configuration;
// called by the Keeper with d.mu held.
func (d *daemon) runningWants() ([]resolve.Want, error) {
	c, err := d.store.Running()
	if err != nil {
		return nil, err
	}
	return wants(c), nil
}

// namesChanged applies the running configuration again after a peer's
// address changed; called by the Keeper with d.mu held.
func (d *daemon) namesChanged() {
	log.Print("a peer's address changed; applying the running configuration again")
	c, err := d.store.Running()
	if err != nil {
		log.Printf("apply after an address change: %v", err)
		return
	}
	st, err := localstate.Load(d.lx.StateDir)
	if err != nil {
		log.Printf("apply after an address change: %v", err)
		return
	}
	if _, err := d.eng.Apply(d.ctx, c, st); err != nil {
		log.Printf("apply after an address change: %v", err)
	}
	d.noteIKE()
}

// watchFailover looks every second whether the cluster addresses came to
// this member or left it (D248), and then applies the running
// configuration again: the Failover tunnels start here, or stop.
// keepVPNsUp starts the VPN Connections that start by themselves when
// they have no tunnel, and closes a second IKE SA of one (D355): see
// engine.KeepUp. It takes turns with commits.
func (d *daemon) keepVPNsUp() {
	t := time.NewTicker(engine.KeepEvery)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-t.C:
		}
		d.mu.Lock()
		d.eng.KeepUp(d.ctx, time.Now(), log.Printf)
		d.mu.Unlock()
	}
}

func (d *daemon) watchFailover() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-t.C:
		}
		now := d.eng.RoleNow(d.ctx)
		if now == engine.RoleNone || now == d.eng.Role() {
			continue
		}
		d.mu.Lock()
		// Looked at again with the lock: an apply may have seen it already.
		if now = d.eng.RoleNow(d.ctx); now != engine.RoleNone && now != d.eng.Role() {
			log.Printf("cluster addresses: this member is now %s; applying the running configuration again", now)
			if c, err := d.store.Running(); err == nil {
				if st, err := localstate.Load(d.lx.StateDir); err == nil {
					if _, err := d.eng.Apply(d.ctx, c, st); err != nil {
						log.Printf("apply after the cluster addresses moved: %v", err)
					}
					d.noteIKE()
				}
			}
		}
		d.mu.Unlock()
	}
}

// noteIKE records the IKE daemons' runs as an apply left them; called with
// d.mu held, or before anything else runs.
func (d *daemon) noteIKE() {
	if ids, err := d.lx.IKEInvocations(d.ctx); err == nil {
		d.ikeMu.Lock()
		d.ikeRuns = ids
		d.ikeMu.Unlock()
	}
}

// ikeEvery is how often vgwd looks whether an IKE daemon started again.
const ikeEvery = 10 * time.Second

// watchIKE applies the running configuration again when an IKE daemon was
// started again by someone else than vgwd (D315): by systemd after it
// failed, by the watchdog after it no longer answered or ran replaced files,
// or by an admin. Such a daemon starts without the VPN Connections, which
// vgwd loads into it (found in the lab: the watchdog restarted one and it
// stayed empty).
func (d *daemon) watchIKE() {
	t := time.NewTicker(ikeEvery)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-t.C:
		}
		d.mu.Lock()
		ids, err := d.lx.IKEInvocations(d.ctx)
		var again []string
		d.ikeMu.Lock()
		if err == nil {
			for unit, id := range ids {
				if was, ok := d.ikeRuns[unit]; ok && id != "" && id != was {
					again = append(again, unit)
				}
			}
		}
		d.ikeMu.Unlock()
		if len(again) > 0 {
			sort.Strings(again)
			log.Printf("%s started again by someone else; applying the running configuration again", strings.Join(again, ", "))
			if c, err := d.store.Running(); err == nil {
				if st, err := localstate.Load(d.lx.StateDir); err == nil {
					if _, err := d.eng.Apply(d.ctx, c, st); err != nil {
						log.Printf("apply after an IKE daemon started again: %v", err)
					}
				}
			}
			d.noteIKE()
		} else if err == nil {
			// A daemon that stopped, or a new one: as it is now.
			d.ikeMu.Lock()
			for unit, id := range ids {
				if _, ok := d.ikeRuns[unit]; !ok || id == "" {
					if d.ikeRuns == nil {
						d.ikeRuns = map[string]string{}
					}
					d.ikeRuns[unit] = id
				}
			}
			d.ikeMu.Unlock()
		}
		d.mu.Unlock()
	}
}

// Main is vgwd: the apply daemon (SPEC §9). It runs as root and is the
// only process that changes the system.
func Main() {
	once := flag.Bool("once", false, "apply the running configuration and exit")
	every := flag.Duration("resolve-interval", ResolveInterval, "how often peer host names are looked up again")
	showVersion := flag.Bool("version", false, "print the version and exit")
	complete.Flags(flag.CommandLine) // the shell's completion (D337)
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	log.SetFlags(0)
	log.SetPrefix("vgwd: ")
	// What the other member of a cluster, a daemon or a command says goes
	// into it: an entry stays one line (D363).
	log.SetOutput(plain.Log(os.Stderr))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	lx := platform.NewLinux()
	if !lx.IsRoot() {
		log.Fatal("must run as root")
	}
	// Before anything holds a secret: no core dumps, no debugging by
	// others, for this process and for the machine (D98).
	if err := lx.ProtectProcess(); err != nil {
		log.Fatalf("protect process: %v", err)
	}
	if err := lx.HardenMemory(ctx); err != nil {
		log.Fatalf("hardening: %v", err)
	}
	// What vgwd, and everything it starts, can no longer do (D297).
	if sandbox, err := lx.ConfineRoot(); err != nil {
		log.Fatalf("confine: %v", err)
	} else {
		log.Printf("confined: %s", sandbox)
	}
	// A conversion whose confirmation time ran out while the machine was
	// off or vgwd was down is undone before anything is placed.
	if deadline, pending, perr := confirm.Pending(lx.StateDir); pending && (perr != nil || !time.Now().Before(deadline)) {
		// Started, as far as systemd goes: a service that ends before it
		// says so has failed, and would be started again.
		notifyReady()
		undo(ctx, lx)
		return
	}

	store, err := cfgstore.Open(lx.StateDir)
	if err != nil {
		log.Fatalf("configuration store: %v", err)
	}
	// The configuration is this gateway's view of a file that may hold
	// other gateways too; one from before that format becomes this
	// gateway's own (D164).
	if err := identity.Recover(lx.StateDir); err != nil {
		log.Printf("gateway identity: the new %s could not be put in place: %v", identity.CAName, err)
	}
	haveID := false
	if id, ierr := identity.Load(lx.StateDir); ierr != nil {
		log.Printf("gateway identity: %v; the configuration is read as it is", ierr)
	} else {
		haveID = true
		host, _ := os.Hostname()
		store.SetGateway(id.UUID, host)
		done, merr := store.Migrate(time.Now())
		for _, what := range done {
			log.Printf("the %s configuration was converted to the format with a section per gateway", what)
		}
		if merr != nil {
			log.Printf("configuration: %v", merr)
		}
	}
	sup := supervise.New(log.Printf)
	defer sup.StopAll()
	// A replacement of the PKI that was interrupted is finished before
	// anything looks at the PKI.
	pkiSync := &pkisync.Store{StateDir: lx.StateDir}
	pkiSync.Recover()
	d := &daemon{lx: lx, store: store, eng: &engine.Engine{P: lx, Sup: sup}, pki: pkiStore(lx.StateDir), pkiSync: pkiSync, ctx: ctx, web: &webState{}}
	// A packet capture of an earlier run is not kept (D261).
	d.eng.DropCapture()
	d.eng.Creds = d.creds
	d.eng.CertKeys = d.certKey
	d.eng.TrustedCA = d.trustedCA
	d.alerts = alerts.New(lx.StateDir, func() string { h, _ := os.Hostname(); return h })
	d.alerts.Trust = d.trustedCA
	d.assets = &assetstore.Store{Dir: filepath.Join(lx.StateDir, "assets")}
	d.names = resolve.Open(lx.StateDir, resolve.System)
	d.eng.Resolve = d.names.Get
	d.keeper = resolve.NewKeeper(d.names, &d.mu, d.runningWants, d.namesChanged)
	d.keeper.Every = *every
	// Who may reach the cluster port is part of the packet filter from the
	// first apply on; the process behind the port is started further down.
	d.accounts = newAccountsSync(d)
	d.cluster = &clusterCtl{d: d, sup: sup}
	d.eng.Cluster = d.cluster.from

	st, err := localstate.Load(lx.StateDir)
	if err != nil {
		// The interfaces are left as they are: management keeps working
		// under the operating system's own configuration (D8).
		log.Fatalf("local state: %v", err)
	}
	// Swap is opened with a new key at every boot by the init system
	// (D98, D327); one that did not open is reported. The gateway runs on
	// without it: plain swap is never switched back on.
	for _, r := range st.Swap {
		if !lx.SwapOn(r) {
			log.Printf("encrypted swap on %s is not in use: see systemctl status 'systemd-cryptsetup@*'", r.Device)
		}
	}
	// A commit that was on trial when vgwd or the machine stopped was
	// never confirmed: the configuration before it is the one to run.
	d.undoTrialAtStart()
	// The time servers that a setup wizard chose go into this gateway's
	// section before the first apply gives chrony the default (D372).
	if haveID {
		cst, cerr := cluster.LoadState(lx.StateDir)
		adoptSetupTime(store, lx, cerr != nil || cst.Mode == cluster.ModeClustered, time.Now())
	}
	running, err := store.Running()
	if err != nil {
		log.Fatalf("running configuration: %v", err)
	}
	report, err := d.applyAtStart(running, st)
	for _, l := range report {
		log.Print(l)
	}
	if err != nil {
		// Not fatal: the control socket must come up so that the admin can
		// correct what is wrong (a label without an interface, for one).
		log.Printf("the running configuration could not be applied: %v", err)
	} else if text, _ := store.RunningText(); config.OldLabels(text) && !store.Pending() {
		// A configuration with labels of before D202 was read as one with
		// the labels of now, and applied so. It is written that way too:
		// the same text on both members of a cluster, each for itself.
		if err := store.Promote(running, time.Now(), "the upgrade to labels of four digits"); err != nil {
			log.Printf("the configuration could not be written with its labels of four digits: %v", err)
		} else {
			log.Print("the configuration is written with its labels of four digits (OUT-0001); the one before is kept as a revision")
		}
	}
	if *once {
		return
	}

	// The unprivileged processes (SPEC §9): their users, their sockets,
	// then the processes themselves, with the sockets handed over.
	apiUID, apiGID, err := lx.ServiceUser(ctx, platform.UserAPI)
	if err != nil {
		log.Fatalf("user %s: %v", platform.UserAPI, err)
	}
	webUID, webGID, err := lx.ServiceUser(ctx, platform.UserWeb)
	if err != nil {
		log.Fatalf("user %s: %v", platform.UserWeb, err)
	}
	_ = webGID
	ln, err := lx.ListenControl(apiGID)
	if err != nil {
		log.Fatalf("control socket: %v", err)
	}
	// Each request by itself: what must not overlap is under the lock in
	// handle; a report of the web service about the accounts waits for none.
	go control.ServeEachAs(ln, lx.AllowedPeer(apiUID), lx.PeerUID, d.handle)
	// vgwd answers: systemd counts it started (Type=notify, D332), and the
	// watch, which is started after it, begins to ask it.
	notifyReady()
	if err := startAPI(lx, sup, apiUID, apiGID, webUID, webGID); err != nil {
		log.Fatalf("API server: %v", err)
	}
	// Certificates half way through their lives are renewed before the
	// processes that use them start (D294); the web certificate names the
	// gateway as it is now (D355).
	d.renewCerts(nil)
	d.refreshWebNames(false)
	if mgmt, ok := st.Management(); ok {
		if err := d.startWeb(ctx, lx, sup, mgmt.Device, webUID, webGID); err != nil {
			// The gateway still works and can be administered with the
			// command-line tool.
			log.Printf("web interface not started: %v", err)
		}
	}
	// The cluster channel: its user, the socket on which vgwd answers it
	// and nothing else, and the process itself if this gateway is in a
	// cluster. A gateway that is not has no such process and no open port.
	d.cluster.uid, d.cluster.gid, err = lx.ServiceUser(ctx, platform.UserCluster)
	if err != nil {
		log.Fatalf("user %s: %v", platform.UserCluster, err)
	}
	cln, err := lx.ListenUnixFor(lx.ClusterSocket(), d.cluster.gid)
	if err != nil {
		log.Fatalf("cluster socket: %v", err)
	}
	go control.Serve(cln, lx.OnlyUID(d.cluster.uid), d.cluster.fromProcess)
	d.cluster.atStart()
	go d.keeper.Run(ctx)
	go d.watchFailover()
	go d.watchIKE()
	go d.keepVPNsUp()
	go d.backupLoop()
	go d.alerts.Run(ctx)
	go d.watchAlerts()
	go d.updates.watch(d)
	go d.updateLoop()
	go d.watchCerts(sup)
	go d.watchCRLs()
	defer ln.Close()

	log.Printf("version %s running", version)
	if deadline, pending, _ := confirm.Pending(lx.StateDir); pending {
		log.Printf("the conversion must be confirmed with \"vgw-init confirm\" before %s, or it is undone and the machine reboots",
			localzone.In(deadline).Format("15:04:05"))
		switch confirm.Wait(ctx, lx.StateDir, time.Now, 2*time.Second) {
		case confirm.Confirmed:
			log.Print("conversion confirmed")
		case confirm.Expired:
			sup.StopAll()
			undo(ctx, lx)
			return
		}
	}
	<-ctx.Done()
	log.Print("stopping")
}

// notifyReady tells systemd that vgwd has started (Type=notify, D332):
// its control socket answers. Until then the service is "activating",
// which the watchdog does not count against it; a start that never ends is
// systemd's to stop (TimeoutStartSec). The programs vgwd runs from now on
// are not given the socket.
func notifyReady() {
	watch.Notify("READY=1")
	_ = os.Unsetenv("NOTIFY_SOCKET")
}

func undo(ctx context.Context, lx *platform.Linux) {
	log.Print("the conversion was not confirmed in time: undoing it and rebooting into the earlier network configuration")
	if err := lx.UndoKeysOnlySSH(ctx); err != nil {
		log.Printf("undo: SSH: %v", err)
	}
	if err := confirm.Undo(ctx, lx, lx, lx.StateDir); err != nil {
		log.Printf("undo: %v", err)
	}
}

func fail(format string, a ...any) control.Response {
	return control.Response{Error: fmt.Sprintf(format, a...)}
}

// check validates a configuration against its own rules and against this
// machine's interface labels.
func (d *daemon) check(c *config.Config, st *localstate.State) []string {
	var out []string
	for _, p := range c.ValidateAll() {
		out = append(out, p.String())
	}
	// In a cluster a member without values of its own is how the second
	// member starts, not a configuration from other hardware.
	if !c.HasSection() && !d.cluster.clustered() {
		// §8.8: the configuration belongs to other hardware.
		var names []string
		for _, g := range c.OtherGateways() {
			names = append(names, g.Name+" ("+g.UUID+")")
		}
		out = append(out, "this configuration has values for "+strings.Join(names, " and ")+
			" and no values for this gateway. The gateway does not apply their values here. If this machine is one of them, say so in the web interface under System, Configuration Mismatch. If you save a change here, the gateway makes a section for this gateway instead")
	}
	out = append(out, d.checkManagement(c, st)...)
	out = append(out, d.checkPKI(c)...)
	// Classic RADIUS depends on MD5 (SPEC §10.1, D281).
	if c.RADIUSOn() != nil && d.lx.FIPS() {
		out = append(out, "RADIUS authentication: it is not available in FIPS mode. Disable it")
	}
	// So does TACACS+: its body is hidden with MD5 (RFC 8907 §4.5, D299).
	if c.TACACSOn() != nil && d.lx.FIPS() {
		out = append(out, "TACACS+ authentication: it is not available in FIPS mode. Disable it")
	}
	algs, _ := d.checkAlgorithms(c)
	out = append(out, algs...)
	if missing, err := engine.Dangling(d.ctx, d.lx, c, st); err == nil {
		for _, m := range missing {
			out = append(out, "label "+m)
		}
	}
	return out
}

// handle answers one request. What a commit means for the other member of
// a cluster is found out after the lock is released: the other member's
// own answer needs it.
func (d *daemon) handle(req control.Request) control.Response {
	// The watchdog asks whether vgwd answers (D315), and what it did.
	if req.Op == control.OpPing {
		return d.ping(req)
	}
	if req.Op == control.OpWatch {
		return d.watchStatus()
	}
	// The other member's status is waited for without holding anything.
	if req.Op == control.OpStatus && req.Which == control.WhichPeer {
		return d.cluster.peerStatus()
	}
	// The API server's report on the accounts waits for nothing.
	if req.Op == control.OpAccounts {
		return d.accounts.fromAPI(req)
	}
	// The updates and the power of the gateway (D374): the service does the
	// work, and a refresh runs in the background.
	if req.Op == control.OpUpdates {
		return d.opUpdates(req)
	}
	if req.Op == control.OpPower {
		return d.opPower(req)
	}
	// A backup, its test and a scan may take minutes (D320).
	if req.Op == control.OpBackup {
		return d.opBackup(req)
	}
	// A test alert may take a minute (D375).
	if req.Op == control.OpAlerts {
		return d.opAlerts(req)
	}
	// A troubleshooting tool may run for a minute: it reads what it needs
	// and then holds nothing (D261).
	if req.Op == control.OpDiag {
		if req.Root && req.Diag != nil {
			req.Diag.Superuser = true
		}
		// On the other member of the cluster, over the cluster channel (D264).
		if req.Which == control.WhichPeer {
			return d.cluster.peerDiag(req)
		}
		return d.diag(req)
	}
	resp := d.locked(req)
	if req.Op == control.OpCommit && resp.OK {
		resp.Report = append(resp.Report, d.cluster.committed(resp.ConfirmSeconds > 0)...)
	}
	// Taking over another gateway's values changed the configuration as a
	// commit does: the other member gets it (SPEC §8.8).
	if req.Op == control.OpMismatch && req.Sub == "take" && resp.OK {
		resp.Report = append(resp.Report, d.cluster.committed(false)...)
	}
	if req.Op == control.OpConfirm && resp.OK {
		d.cluster.nudge()
	}
	// A label given or cleared goes to the other member now (D197).
	if (req.Op == control.OpLabel || req.Op == control.OpVLAN || req.Op == control.OpCommit) && resp.OK && d.cluster.clustered() {
		d.cluster.nudge()
	}
	// A change of the PKI goes to the other member now.
	if req.Op == control.OpPKI && resp.OK && req.Sub != control.PKIList && req.Sub != control.PKIShow && d.cluster.clustered() {
		d.cluster.nudge()
	}
	return resp
}

// diag runs a troubleshooting tool against the running configuration.
func (d *daemon) diag(req control.Request) control.Response {
	d.mu.Lock()
	c, err := d.store.Running()
	var st *localstate.State
	if err == nil {
		st, err = localstate.Load(d.lx.StateDir)
	}
	d.mu.Unlock()
	if err != nil {
		return fail("%v", err)
	}
	if q := req.Diag; q != nil && (q.Tool == control.DiagPing || q.Tool == control.DiagTraceroute || q.Tool == control.DiagCapture || q.Tool == control.DiagCaptureDelete) {
		log.Printf("troubleshooting: %s instance=%q destination=%q source=%q interface=%q filter=%q", q.Tool, q.Instance, q.Target, q.Source, q.Interface, q.Filter)
	}
	out, data, err := d.eng.Diag(d.ctx, c, st, req.Diag)
	if err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true, Diag: out, Data: data}
}

// lockedOps are the operations that take turns with commits: each is
// given the request and the local state, loaded for it (S1, D296).
var lockedOps = map[string]func(*daemon, control.Request, *localstate.State) control.Response{
	control.OpCluster:         (*daemon).opCluster,
	control.OpShow:            (*daemon).opShow,
	control.OpLoad:            (*daemon).opLoad,
	control.OpLoadRevision:    (*daemon).opLoadRevision,
	control.OpValidate:        (*daemon).opValidate,
	control.OpDiscard:         (*daemon).opDiscard,
	control.OpCommit:          (*daemon).opCommit,
	control.OpConfirm:         (*daemon).opConfirm,
	control.OpFilter:          (*daemon).opFilter,
	control.OpStatus:          (*daemon).opStatus,
	control.OpBGPRoutes:       (*daemon).opBGPRoutes,
	control.OpFailoverRelease: (*daemon).opFailoverRelease,
	control.OpFailover:        (*daemon).opFailover,
	control.OpAdminAuth:       (*daemon).opAdminAuth,
	control.OpIKEAlgs:         (*daemon).opIKEAlgs,
	control.OpLLDP:            (*daemon).opLLDP,
	control.OpLoginNotice:     (*daemon).opLoginNotice,
	control.OpAsset:           (*daemon).opAsset,
	control.OpMismatch:        (*daemon).opMismatch,
	control.OpOSPFStatus:      (*daemon).opOSPFStatus,
	control.OpBGPClear:        (*daemon).opBGPClear,
	control.OpRestart:         (*daemon).opRestart,
	control.OpBGPDetail:       (*daemon).opBGPDetail,
	control.OpBGPStatus:       (*daemon).opBGPStatus,
	control.OpRoutes:          (*daemon).opRoutes,
	control.OpOverview:        (*daemon).opOverview,
	control.OpSystem:          (*daemon).opSystem,
	control.OpPorts:           (*daemon).opPorts,
	control.OpPKI:             (*daemon).opPKI,
	control.OpLabelsIn:        (*daemon).opLabelsIn,
	control.OpBundle:          (*daemon).opBundle,
	control.OpVLAN:            (*daemon).opVLAN,
	control.OpLabel:           (*daemon).opLabel,
}

func (d *daemon) locked(req control.Request) control.Response {
	d.mu.Lock()
	defer d.mu.Unlock()
	st, err := localstate.Load(d.lx.StateDir)
	if err != nil {
		return fail("local state: %v", err)
	}
	if op := lockedOps[req.Op]; op != nil {
		resp := op(d, req, st)
		if what := auditWhat(req); what != "" {
			log.Print(auditLine(req, what+": "+auditOutcome(resp)))
		}
		return resp
	}
	return fail("unknown operation %q", req.Op)
}

func (d *daemon) opCluster(req control.Request, st *localstate.State) control.Response {
	return d.cluster.fromAdmin(req)
}

func (d *daemon) opShow(req control.Request, st *localstate.State) control.Response {
	switch req.Which {
	case "revisions", "revision":
		return d.showHistory(req)
	}
	get := d.store.Candidate
	if req.Which == "running" {
		get = d.store.Running
	}
	c, err := get()
	if err != nil {
		return fail("%v", err)
	}
	b, err := c.Marshal()
	if err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true, Text: string(b), Pending: d.store.Pending(), CandidateRevision: d.store.CandidateRevision(), Gateway: c.Gateway(), GatewayName: c.GatewayName(),
		Members: d.cluster.members(c.Gateway(), c.GatewayName())}

}

// outdated refuses a request that would write over a candidate it was not
// made from (D363).
func (d *daemon) outdated(req control.Request) (control.Response, bool) {
	now := d.store.CandidateRevision()
	who, changed := "", false
	if req.Seen != 0 {
		who, changed = d.store.ChangedSince(req.Seen, committer(req))
	}
	msg := "somebody else changed the configuration meanwhile"
	switch {
	case changed && who != "":
		msg += " (" + who + ")"
	case changed:
	case req.Base != 0 && req.Base != now:
		if who, other := d.store.ChangedSince(req.Base, committer(req)); !other {
			msg = "the configuration changed meanwhile, in a different window or at the same time"
		} else if who != "" {
			msg += " (" + who + ")"
		}
	default:
		return control.Response{}, false
	}
	resp := fail("%s. Thus nothing was saved. Look at the configuration as it is now, and then save again", msg)
	resp.Changed, resp.CandidateRevision = true, now
	return resp, true
}

func (d *daemon) opLoad(req control.Request, st *localstate.State) control.Response {
	if resp, old := d.outdated(req); old {
		return resp
	}
	cur, err := d.store.Candidate()
	if err != nil {
		return fail("%v", err)
	}
	if err := config.Syntax([]byte(req.Text)); err != nil {
		return fail("the configuration cannot be read: %v", err)
	}
	// A file in the format of before has no place for another
	// gateway's values: loading it here would drop them.
	if others := cur.OtherGateways(); len(others) > 0 && !config.IsShared([]byte(req.Text)) {
		return fail("this file is in the old format, with no sections for each gateway, and the configuration has %d other gateway(s). If the gateway loads this file, the values of these gateways will be lost. Start from \"vgw show candidate\"", len(others))
	}
	c, err := config.ParseFor([]byte(req.Text), cur.Gateway(), cur.GatewayName())
	if err != nil {
		return fail("the configuration cannot be read: %v", err)
	}
	// A secret left as the placeholder, as "vgw show" and "vgw edit" give
	// it (D355), keeps the value the object of that name has.
	run, _ := d.store.Running()
	if missing := c.RestoreSecrets(cur, run); len(missing) > 0 {
		return fail("%s is a placeholder for a value that the gateway keeps, but the gateway keeps no value for: %s. Give the value itself", config.Redacted, strings.Join(missing, "; "))
	}
	// The API server has looked at this already, for a better answer; here
	// nothing can come between (D363).
	if req.Role != "" && req.Role != "superuser" {
		if parts := c.SuperuserParts(cur); len(parts) > 0 {
			return fail("only a superuser can change %s", strings.Join(parts, ", "))
		}
	}
	if err := d.store.PutCandidate(c, committer(req), req.Typed); err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true, Problems: append(d.check(c, st), rootsProblems(req, c)...), Pending: d.store.Pending(), CandidateRevision: d.store.CandidateRevision()}

}

// rootsProblems are found in the secrets themselves: two that must differ
// and are the same. Only root, who can read them all, is told ("vgw load",
// "edit", "validate" and "commit"): anybody else would learn whether one
// that was typed is the one that is stored (D363, D365). The API server
// looks at what is typed on the pages.
func rootsProblems(req control.Request, c *config.Config) []string {
	if !req.Root {
		return nil
	}
	return c.SameTypedSecrets()
}

func (d *daemon) opValidate(req control.Request, st *localstate.State) control.Response {
	c, err := d.store.Candidate()
	if err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true, Problems: append(d.check(c, st), rootsProblems(req, c)...), Pending: d.store.Pending()}

}

func (d *daemon) opDiscard(req control.Request, st *localstate.State) control.Response {
	if resp, old := d.outdated(req); old {
		return resp
	}
	if err := d.store.DiscardBy(committer(req)); err != nil {
		return fail("%v", err)
	}
	// With the candidate goes the deletion that was to free a label.
	if len(st.ClearAfter) > 0 {
		st.ClearAfter = nil
		if err := localstate.Save(d.lx.StateDir, st); err != nil {
			return fail("%v", err)
		}
	}
	return control.Response{OK: true}

}

func (d *daemon) opCommit(req control.Request, st *localstate.State) control.Response {
	return d.commit(st, req)

}

func (d *daemon) opConfirm(req control.Request, st *localstate.State) control.Response {
	if req.Sub == control.ConfirmConversion {
		return d.confirmConversion()
	}
	return d.confirmTrial(req)

}

func (d *daemon) opFilter(req control.Request, st *localstate.State) control.Response {
	text, err := d.lx.FilterListing(d.ctx)
	if err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true, Filter: filterrender.Parse(text), Text: text}

}

func (d *daemon) opStatus(req control.Request, st *localstate.State) control.Response {
	c, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	var tunnels []control.Tunnel
	for _, t := range d.eng.Tunnels(d.ctx, c) {
		tunnels = append(tunnels, control.Tunnel{Name: t.Name, State: t.State, Outside: t.Outside, TunnelInterface: t.TunnelInterface,
			Peer: t.Peer, LocalID: t.LocalID, PeerID: t.PeerID, IKE: t.IKE, Since: t.Since, BytesIn: t.BytesIn, BytesOut: t.BytesOut,
			Parts: t.Parts, PartsUp: t.PartsUp, Detail: t.Detail})
	}
	var ospf []control.OSPFNeighbor
	for _, n := range d.eng.OSPF(d.ctx, c, st) {
		ospf = append(ospf, control.OSPFNeighbor{VirtualRouter: n.VirtualRouter, Interface: n.Interface, Family: n.Family,
			Neighbor: n.Neighbor, State: n.State, Detail: n.Detail, Since: n.Since})
	}
	var bgp []control.Neighbor
	for _, n := range d.eng.Neighbors(d.ctx, c) {
		bgp = append(bgp, control.Neighbor{VirtualRouter: n.VirtualRouter, Address: n.Address, Description: n.Description, RemoteAS: n.RemoteAS,
			State: n.State, Detail: n.Detail, Since: n.Since, Received: n.Received, Sent: n.Sent, BFD: n.BFD})
	}
	var bfd []control.BFDPeer
	for _, b := range d.eng.BFD(d.ctx, c, st) {
		bfd = append(bfd, control.BFDPeer{VirtualRouter: b.VirtualRouter, Peer: b.Peer, Local: b.Local, Interface: b.Interface,
			State: b.State, Detail: b.Detail, Since: b.Since, For: b.For})
	}
	text := d.eng.Status(d.ctx, c)
	if d.mismatchOf(c).Mismatch {
		text = "CONFIGURATION MISMATCH: the configuration is for a different gateway. Thus this gateway applies no part of it. Correct this in the web interface under System, Configuration Mismatch.\n\n" + text
	}
	now := time.Now()
	exp := d.expiries(now)
	text += expiryText(exp, now)
	resp := control.Response{OK: true, Text: text, Pending: d.store.Pending(), Tunnels: tunnels, BGP: bgp, OSPF: ospf, BFD: bfd, Expiry: exp}
	// The backups' key and last result, for the other member's pages (D320).
	if c.Backups.On() {
		resp.Backup = d.backupStatus()
	}
	return resp

}

func (d *daemon) opBGPRoutes(req control.Request, st *localstate.State) control.Response {
	c, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	nr, err := d.eng.NeighborRoutes(d.ctx, c, req.Name, req.Neighbor)
	if err != nil {
		return fail("%v", err)
	}
	conv := func(in []engine.BGPRoute) []control.BGPRoute {
		out := []control.BGPRoute{}
		for _, r := range in {
			out = append(out, control.BGPRoute{Prefix: r.Prefix, NextHop: r.NextHop, ASPath: r.ASPath, LocalPref: r.LocalPref, Metric: r.Metric, Accepted: r.Accepted, Best: r.Best, Loop: r.Loop})
		}
		return out
	}
	return control.Response{OK: true, BGPRoutes: &control.BGPRoutes{VirtualRouter: nr.VirtualRouter, Neighbor: nr.Neighbor, RouteMapIn: nr.RouteMapIn,
		RouteMapOut: nr.RouteMapOut, Received: conv(nr.Received), Sent: conv(nr.Sent), Refused: nr.Refused, RefusedKnown: nr.RefusedKnown, Filtered: conv(nr.Filtered), Counts: bgpCounts(nr.Counts)}}

}

func (d *daemon) opFailoverRelease(req control.Request, st *localstate.State) control.Response {
	if err := d.eng.Release(d.ctx); err != nil {
		return fail("%v", err)
	}
	log.Print("cluster addresses: handed to the other member, on request")
	return control.Response{OK: true}

}

func (d *daemon) opFailover(req control.Request, st *localstate.State) control.Response {
	c, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	out := &control.Failover{Role: d.eng.Role(), Addresses: []control.ClusterAddress{}, Tunnels: []string{}}
	if c.ClusterAddresses != nil {
		for _, in := range c.ClusterAddresses.Interfaces {
			for _, a := range in.Addresses {
				out.Addresses = append(out.Addresses, control.ClusterAddress{Interface: in.Label, Address: a})
			}
		}
	}
	for i := range c.VPNConnections {
		if v := &c.VPNConnections[i]; c.Failover(v) {
			out.Tunnels = append(out.Tunnels, v.Name)
		}
	}
	return control.Response{OK: true, Failover: out}

}

func (d *daemon) opAdminAuth(req control.Request, st *localstate.State) control.Response {
	get := d.store.Running
	if req.Which == "candidate" {
		get = d.store.Candidate
	}
	c, err := get()
	if err != nil {
		return fail("%v", err)
	}
	var out control.AdminAuth
	l := c.LDAPOn()
	if req.Which == "candidate" && c.AdminAuth != nil {
		l = c.AdminAuth.LDAP
	}
	if l != nil {
		a := &control.LDAPAuth{Enabled: l.Enabled, Servers: l.Servers, StartTLS: l.SecurityOf() == config.LDAPStartTLS, BindDN: l.BindDN, BindPassword: l.BindPassword,
			BaseDN: l.BaseDN, LoginAttribute: l.LoginAttributeOf(), NoSecondFactor: l.NoSecondFactor, NestedGroups: l.NestedGroups}
		for _, r := range l.Roles {
			a.Roles = append(a.Roles, control.LDAPRole{Group: r.Group, Role: r.Role})
		}
		if l.TrustedCA != "" {
			// Looked up by its name, and never read by a path made from it:
			// the candidate's has been checked by nobody (D363).
			pem, err := d.trustedCA(l.TrustedCA)
			if err != nil {
				return fail("trusted CA %q of LDAP authentication is not in the PKI", l.TrustedCA)
			}
			a.CA = pem
		}
		out.LDAP = a
	}
	r := c.RADIUSOn()
	if req.Which == "candidate" && c.AdminAuth != nil {
		r = c.AdminAuth.RADIUS
	}
	if r != nil {
		a := &control.RADIUSAuth{Enabled: r.Enabled, Secret: r.Secret, RoleAttribute: r.RoleAttributeOf(), NoSecondFactor: r.NoSecondFactor}
		for _, s := range r.Servers {
			a.Servers = append(a.Servers, r.Address(s))
		}
		for _, m := range r.Roles {
			a.Roles = append(a.Roles, control.RADIUSRole{Value: m.Value, Role: m.Role})
		}
		a.NAS, _ = os.Hostname()
		out.RADIUS = a
	}
	t := c.TACACSOn()
	if req.Which == "candidate" && c.AdminAuth != nil {
		t = c.AdminAuth.TACACS
	}
	if t != nil {
		a := &control.TACACSAuth{Enabled: t.Enabled, Secret: t.Secret, Service: t.ServiceOf(), RoleAttribute: t.RoleAttributeOf(), NoSecondFactor: t.NoSecondFactor, Accounting: t.Accounting}
		for _, s := range t.Servers {
			a.Servers = append(a.Servers, t.Address(s))
		}
		for _, m := range t.Roles {
			a.Roles = append(a.Roles, control.RADIUSRole{Value: m.Value, Role: m.Role})
		}
		out.TACACS = a
	}
	b, err := json.Marshal(out)
	if err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true, Text: string(b)}

}

func (d *daemon) opIKEAlgs(req control.Request, st *localstate.State) control.Response {
	missing, known := d.missingAlgorithms()
	return control.Response{OK: true, Missing: missing, Unset: !known}

}

func (d *daemon) opLLDP(req control.Request, st *localstate.State) control.Response {
	c, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	list, err := d.eng.LLDPNeighbors(d.ctx, c, st)
	if err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true, LLDP: list}

}

func (d *daemon) opLoginNotice(req control.Request, st *localstate.State) control.Response {
	c, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	// A picture that is named and not here yet (it comes from the
	// other member) is not said: the product's own is shown meanwhile.
	images := map[string]string{}
	for which, hash := range c.LoginImages {
		if d.assets.Has(hash) {
			images[which] = hash
		}
	}
	if c.LoginNotice == nil {
		return control.Response{OK: true, Unset: true, LoginImages: images}
	}
	return control.Response{OK: true, Text: *c.LoginNotice, LoginImages: images}

}

func (d *daemon) opAsset(req control.Request, st *localstate.State) control.Response {
	switch req.Sub {
	case "put":
		hash, err := d.assets.Put(req.Data)
		if err != nil {
			return fail("%v", err)
		}
		// What no configuration names any more makes way, a day later.
		keep := map[string]bool{hash: true}
		for _, get := range []func() (*config.Config, error){d.store.Running, d.store.Candidate} {
			if c, err := get(); err == nil {
				for _, h := range c.LoginImages {
					keep[h] = true
				}
			}
		}
		d.assets.Prune(keep, 24*time.Hour)
		return control.Response{OK: true, Text: hash}
	case "get":
		data, err := d.assets.Get(req.Name)
		if err != nil {
			return fail("that picture is not on this gateway")
		}
		return control.Response{OK: true, Data: data}
	}
	return fail("unknown picture operation %q", req.Sub)

}

func (d *daemon) opMismatch(req control.Request, st *localstate.State) control.Response {
	return d.mismatch(req, st)

}

func (d *daemon) opOSPFStatus(req control.Request, st *localstate.State) control.Response {
	c, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	ospf, err := d.eng.OSPFStatus(d.ctx, c, req.Name)
	if err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true, OSPFStatus: ospf}

}

func (d *daemon) opBGPClear(req control.Request, st *localstate.State) control.Response {
	c, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	if err := d.eng.BGPClear(d.ctx, c, req.Name, req.Neighbor, req.Sub); err != nil {
		return fail("%v", err)
	}
	log.Printf("BGP: %s of neighbor %s in %s, on request", map[string]string{"in": "routes asked for again", "out": "routes sent again", "session": "session reset"}[req.Sub], req.Neighbor, req.Name)
	return control.Response{OK: true}

}

func (d *daemon) opBGPDetail(req control.Request, st *localstate.State) control.Response {
	c, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	det, err := d.eng.BGPDetail(d.ctx, c, req.Name)
	if err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true, BGPDetail: det}

}

func (d *daemon) opBGPStatus(req control.Request, st *localstate.State) control.Response {
	c, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	bs, err := d.eng.BGPStatus(d.ctx, c, req.Name, req.Neighbor)
	if err != nil {
		return fail("%v", err)
	}
	if req.Neighbor != "" {
		if nr, err := d.eng.NeighborRoutes(d.ctx, c, req.Name, req.Neighbor); err == nil {
			conv := func(in []engine.BGPRoute) []control.BGPRoute {
				out := []control.BGPRoute{}
				for _, r := range in {
					out = append(out, control.BGPRoute{Prefix: r.Prefix, NextHop: r.NextHop, ASPath: r.ASPath, LocalPref: r.LocalPref, Metric: r.Metric, Accepted: r.Accepted, Best: r.Best, Loop: r.Loop})
				}
				return out
			}
			bs.PeerRoutes = &control.BGPRoutes{VirtualRouter: nr.VirtualRouter, Neighbor: nr.Neighbor, RouteMapIn: nr.RouteMapIn,
				RouteMapOut: nr.RouteMapOut, Received: conv(nr.Received), Sent: conv(nr.Sent), Refused: nr.Refused, RefusedKnown: nr.RefusedKnown, Filtered: conv(nr.Filtered), Counts: bgpCounts(nr.Counts)}
		}
	}
	return control.Response{OK: true, BGPStatus: bs}
}

func (d *daemon) opRoutes(req control.Request, st *localstate.State) control.Response {
	c, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	routes, more := d.eng.Routes(d.ctx, c, st)
	resp := control.Response{OK: true, RoutesMore: more}
	for _, r := range routes {
		cr := control.Route{Instance: r.Instance, Destination: r.Destination, Origin: r.Origin, Distance: r.Distance, Metric: r.Metric, Age: r.Age, Used: r.Used}
		for _, h := range r.NextHops {
			cr.NextHops = append(cr.NextHops, control.Hop{Gateway: h.Gateway, Interface: h.Interface, Discard: h.Discard})
		}
		resp.Routes = append(resp.Routes, cr)
	}
	return resp

}

// pingWait is how long a ping waits for a commit or start-up to let go of
// vgwd; then it answers that vgwd is busy, which the watchdog counts apart.
const pingWait = 10 * time.Second

// ping answers the watchdog: only root asks it.
func (d *daemon) ping(req control.Request) control.Response {
	if !req.Root {
		return fail("only root can ask for that")
	}
	deadline := time.Now().Add(pingWait)
	for !d.mu.TryLock() {
		if time.Now().After(deadline) {
			return control.Response{OK: true, Text: control.PingBusy}
		}
		time.Sleep(50 * time.Millisecond)
	}
	d.mu.Unlock()
	return control.Response{OK: true, Text: control.PingOK}
}

// watchStatus is what the watchdog saw and did, as it wrote it.
func (d *daemon) watchStatus() control.Response {
	b, err := os.ReadFile(filepath.Join(d.lx.SysRoot, watch.StatusFile))
	if err != nil {
		if os.IsNotExist(err) {
			return control.Response{OK: true}
		}
		return fail("%v", err)
	}
	return control.Response{OK: true, Text: string(b)}
}

func (d *daemon) opOverview(req control.Request, st *localstate.State) control.Response {
	cand, err := d.store.Candidate()
	if err != nil {
		return fail("%v", err)
	}
	run, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	o := &control.Overview{Pending: d.store.Pending(), CandidateRevision: d.store.CandidateRevision(), Version: version, Members: d.cluster.members(cand.Gateway(), cand.GatewayName())}
	o.Mismatch = d.mismatchOf(run).Mismatch
	o.Hostname, _ = os.Hostname()
	o.Watch = watchOverview(d.lx.SysRoot, time.Now())
	for l := range st.Labels {
		if l != localstate.MgmtLabel {
			o.Labels++
		}
	}
	for _, in := range cand.Interfaces {
		if ref, ok := config.ParseInterface(in.Label); ok && ref.Outside {
			o.Outside++
		} else if ok {
			o.Inside++
		}
	}
	// A label the other cluster member has on no interface: it will
	// not take a commit that uses it (D198, D205).
	if o.Pending {
		var used []string
		for _, in := range cand.Interfaces {
			used = append(used, in.Label)
		}
		if missing, peer := d.cluster.lacking(used); len(missing) > 0 {
			sort.Strings(missing)
			o.Warnings = append(o.Warnings, fmt.Sprintf("%s has no interface for %s. It will not accept this commit until each of these labels has an interface there (Network, Interfaces, Ethernet on %s).",
				peer, strings.Join(missing, ", "), peer))
		}
	}
	o.Tunnels, o.VPNs = len(cand.TunnelInterfaces), len(cand.VPNConnections)
	o.Committed = len(run.VPNConnections) > 0
	if m, _ := trial.Pending(d.lx.StateDir); m != nil {
		if left := int(time.Until(m.Deadline).Seconds()); left > 0 {
			o.ConfirmSeconds, o.ConfirmUntil = left, localzone.In(m.Deadline).Format("15:04:05")
		}
	}
	o.Updates = d.updatesOverview()
	if run.Backups.On() {
		o.Backup = backupInfo("", backup.Load(d.lx.StateDir))
	}
	// What expires here, and the other member's own certificates as its
	// last status said (D317); the shared PKI is the same there.
	o.Expiry = d.expiries(time.Now())
	if name, list := d.cluster.peerExpiry(); name != "" {
		for _, e := range list {
			if memberOwn(e) {
				e.Member = name
				o.Expiry = append(o.Expiry, e)
			}
		}
		sort.SliceStable(o.Expiry, func(i, j int) bool { return o.Expiry[i].At.Before(o.Expiry[j].At) })
	}
	return control.Response{OK: true, Overview: o}

}

func (d *daemon) opSystem(req control.Request, st *localstate.State) control.Response {
	mgmt, ok := st.Management()
	if !ok {
		return fail("this gateway has no recorded management interface")
	}
	now, err := d.lx.ManagementNow(d.ctx, mgmt.Device)
	if err != nil {
		return fail("%v", err)
	}
	out := &control.SystemNow{Hostname: now.Hostname, Domain: now.Domain, Device: mgmt.Device, Addresses: []string{}, Gateways: []string{}, Routes: []control.SystemRoute{}, DNS: []string{}, Search: now.Search}
	for _, a := range now.Addrs {
		out.Addresses = append(out.Addresses, a.String())
	}
	for _, g := range now.Gateways {
		out.Gateways = append(out.Gateways, g.String())
	}
	for _, r := range now.Routes {
		out.Routes = append(out.Routes, control.SystemRoute{Destination: r.Dst.String(), Gateway: r.Via.String()})
	}
	for _, n := range now.DNS {
		out.DNS = append(out.DNS, n.String())
	}
	if out.Search == nil {
		out.Search = []string{}
	}
	tn := d.lx.TimeNow(d.ctx)
	out.TimeKnown, out.TimeFollows, out.TimeSources = tn.Known, tn.Follows, tn.Sources
	out.TimeFromSetup = d.lx.SetupSourcesOfEarlierRelease()
	out.TimeZone, out.TimeZones = d.lx.TimeZone(), d.lx.ZoneNames()
	return control.Response{OK: true, System: out}

}

func (d *daemon) opPorts(req control.Request, st *localstate.State) control.Response {
	text, list, err := d.ports(st)
	if err != nil {
		return fail("%v", err)
	}
	var wv []string
	for _, v := range st.WaitingVLANs {
		on := v.Parent
		if v.Device != "" { // the label of the interface there
			on = v.Device + ", " + v.Parent
		}
		wv = append(wv, fmt.Sprintf("VLAN %d (on %s of the other member)", v.ID, on))
	}
	return control.Response{OK: true, Text: text, Ports: list, Waiting: st.Waiting, WaitingVLANs: wv}

}

func (d *daemon) opPKI(req control.Request, st *localstate.State) control.Response {
	return d.handlePKI(req)

}

func (d *daemon) opLabelsIn(req control.Request, st *localstate.State) control.Response {
	var peer struct {
		Labels map[string]localstate.LabelRec `json:"labels"`
		VLANs  map[string]localstate.VLANRec  `json:"vlans"`
	}
	if err := json.Unmarshal([]byte(req.Text), &peer); err != nil {
		return fail("%v", err)
	}
	running, _ := d.store.Running()
	inUse := func(label string) bool { return running != nil && running.Interface(label) != nil }
	takeLabels := func() ([]string, bool, error) {
		ports, err := d.lx.Ports(d.ctx)
		if err != nil {
			return nil, false, err
		}
		var names []localstate.PortName
		for _, p := range ports {
			names = append(names, localstate.PortName{Name: p.Name, MAC: p.MAC})
		}
		did, save := st.TakeLabels(peer.Labels, names, inUse)
		return did, save, nil
	}
	// The labels of the Ethernet interfaces first: a VLAN is found by
	// the label of the interface it is on. Then the VLANs, then the
	// labels again, for those that are on a VLAN just made.
	was := map[string]string{}
	for l, a := range st.Labels {
		was[l] = a.Device
	}
	did, save, err := takeLabels()
	if err != nil {
		return fail("%v", err)
	}
	ports, err := d.lx.Ports(d.ctx)
	if err != nil {
		return fail("%v", err)
	}
	mgmt := map[string]bool{}
	for l, a := range st.Labels {
		if l == localstate.MgmtLabel || localstate.IsMgmtMore(l) {
			mgmt[a.Device] = true
		}
	}
	var parents []string
	for _, p := range ports {
		if p.Parent == "" && !mgmt[p.Name] {
			parents = append(parents, p.Name)
		}
	}
	did2, save2 := st.TakeVLANs(peer.VLANs, parents, was,
		func(parent string, id int) (string, error) {
			name, err := d.lx.MakeVLAN(d.ctx, parent, id)
			if err == nil {
				_ = d.lx.HoldPort(d.ctx, name)
			}
			return name, err
		},
		func(device string) error { return d.lx.RemoveMadeDevice(d.ctx, device) })
	did3, save3, err := takeLabels()
	if err != nil {
		return fail("%v", err)
	}
	if !save && !save2 && !save3 {
		return control.Response{OK: true}
	}
	for _, line := range append(append(did, did2...), did3...) {
		log.Printf("cluster: %s", line)
	}
	if err := localstate.Save(d.lx.StateDir, st); err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true}

}

func (d *daemon) opBundle(req control.Request, st *localstate.State) control.Response {
	// A bundle by its path on the gateway is the console's: the web
	// interface hands the bundle over as data, after the superuser's
	// password. vgw-api cannot name a file for root to write or read
	// (D293).
	if (req.Sub == "export" || req.Sub == "import" || req.Sub == "show") && !req.Root {
		return fail("only root on the console can use a bundle from its file on the gateway")
	}
	switch req.Sub {
	case "export":
		return d.bundleExport(req.Name, req.Text)
	case "import":
		return d.bundleImport(req.Name, req.Text)
	case "show":
		return d.bundleShow(req.Name, req.Text)
	case "export-data":
		return d.bundleExportData(req.Text)
	case "show-data":
		return d.bundleShowData(req.Data, req.Text)
	case "import-data":
		return d.bundleImportData(req.Data, req.Text, "from the web interface")
	}
	return fail("unknown bundle operation %q", req.Sub)

}

func (d *daemon) opVLAN(req control.Request, st *localstate.State) control.Response {
	switch req.Sub {
	case "add":
		name, err := d.vlanAdd(st, req.Device, req.VLAN)
		if err != nil {
			return fail("%v", err)
		}
		return control.Response{OK: true, Device: name}
	case "delete":
		if err := d.vlanDelete(st, req.Device); err != nil {
			return fail("%v", err)
		}
		return control.Response{OK: true}
	}
	return fail("unknown VLAN operation %q", req.Sub)

}

func (d *daemon) opLabel(req control.Request, st *localstate.State) control.Response {
	if req.Sub == "after-commit" {
		// The interface is being deleted: its label goes with it, at
		// the commit that puts the deletion in force (D194).
		if a, ok := st.Labels[req.Label]; ok && a.Device != "" && !localstate.IsMgmtMore(req.Label) && req.Label != localstate.MgmtLabel {
			st.ClearAfter = append(without(st.ClearAfter, req.Label), req.Label)
			if err := localstate.Save(d.lx.StateDir, st); err != nil {
				return fail("%v", err)
			}
		}
		return control.Response{OK: true}
	}
	if why := d.superusersLabel(req); why != "" {
		return fail("%s", why)
	}
	if err := d.label(st, req.Label, req.Device); err != nil {
		return fail("%v", err)
	}
	// A further management interface is put in place, or taken out,
	// at once: what runs is applied again with the labels as they
	// now are (the packet filter names the management interfaces).
	if localstate.IsMgmtMore(req.Label) {
		if m, _ := trial.Pending(d.lx.StateDir); m != nil {
			return control.Response{OK: true, Report: []string{"A commit is not confirmed yet. The interface moves at the next commit after that commit."}}
		}
		if now, err := localstate.Load(d.lx.StateDir); err == nil {
			if running, err := d.store.Running(); err == nil {
				if _, err := d.apply(running, now); err != nil {
					return fail("the label is set, but the running configuration could not be applied again: %v", err)
				}
			}
		}
	}
	return control.Response{OK: true}
}

func (d *daemon) ports(st *localstate.State) (string, []control.Port, error) {
	ports, err := d.lx.Ports(d.ctx)
	if err != nil {
		return "", nil, err
	}
	// A card added while the gateway runs comes up in the management
	// routing instance, switched off. It is put with the unused interfaces
	// as soon as it is seen, not only at the next commit (D200). Only a
	// card that is exactly that is touched: no label, switched off, no
	// address, no default route.
	carries := map[string]bool{}
	for _, a := range st.Labels {
		carries[a.Device] = true
	}
	moved := false
	for _, p := range ports {
		if p.InDefault && !p.AdminUp && !p.DefaultRoute && len(p.Addrs) == 0 && !carries[p.Name] {
			if err := d.lx.HoldPort(d.ctx, p.Name); err == nil {
				log.Printf("interface %s is new and unused: placed with the unused interfaces", p.Name)
				moved = true
			}
		}
	}
	if moved {
		if ports, err = d.lx.Ports(d.ctx); err != nil {
			return "", nil, err
		}
	}
	var list []control.Port
	labelOf := map[string]string{}
	for l, a := range st.Labels {
		labelOf[a.Device] = l
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-10s %-18s %-8s %-10s %-12s %s\n", "INTERFACE", "MAC", "LINK", "LABEL", "INSTANCE", "ADDRESSES")
	for _, p := range ports {
		link := "down"
		if p.LinkUp {
			link = "up"
		}
		where := "?"
		switch {
		case p.InDefault:
			where = "default"
		case p.In != nil:
			where = p.In.Label()
		}
		var addrs []string
		for _, a := range p.Addrs {
			if !(a.Addr().Is6() && a.Addr().IsLinkLocalUnicast()) {
				addrs = append(addrs, a.String())
			}
		}
		list = append(list, control.Port{Device: p.Name, MAC: p.MAC, Link: p.LinkUp, Label: labelOf[p.Name], Instance: where, Addresses: addrs, Parent: p.Parent, VLAN: p.VLAN, Speed: p.Speed, Duplex: p.Duplex})
		label := labelOf[p.Name]
		if label == "" {
			label = "-"
		}
		fmt.Fprintf(&b, "%-10s %-18s %-8s %-10s %-12s %s\n", p.Name, p.MAC, link, label, where, strings.Join(addrs, ", "))
	}
	// Labels whose interface is gone.
	var gone []string
	for l, a := range st.Labels {
		found := false
		for _, p := range ports {
			found = found || p.Name == a.Device
		}
		if !found {
			gone = append(gone, fmt.Sprintf("%s (was %s, %s)", l, a.Device, a.MAC))
		}
	}
	sort.Strings(gone)
	for _, g := range gone {
		fmt.Fprintf(&b, "label without an interface: %s\n", g)
	}
	return b.String(), list, nil
}

// label assigns a label to a device on this machine, or clears it. The
// assignment is local: it never travels with the configuration (D38).
func (d *daemon) label(st *localstate.State, label, device string) error {
	_, isOut := config.OutsideNumber(label)
	_, isIn := config.InsideNumber(label)
	isMgmt := localstate.IsMgmtMore(label)
	if !isOut && !isIn && !isMgmt {
		return fmt.Errorf("%q is not a label that can be assigned. Use OUT-0001 to OUT-0998 or IN-0001 to IN-9999", label)
	}
	if device == "" {
		running, err := d.store.Running()
		if err != nil {
			return err
		}
		if isMgmt {
			// A further management interface that is given up goes back
			// to the unused ports at once: it must not stay reachable.
			if running.System != nil {
				for _, p := range running.System.Ports {
					if p.Label == label && len(p.Addresses) > 0 {
						return fmt.Errorf("the running configuration has addresses for %s. Remove them on the IP Address tab and commit first", label)
					}
				}
			}
			if was, ok := st.Labels[label]; ok && was.Device != "" {
				if err := d.lx.HoldPort(d.ctx, was.Device); err != nil {
					return fmt.Errorf("%s could not be taken out of the management network: %w", was.Device, err)
				}
			}
			delete(st.Labels, label)
			return localstate.Save(d.lx.StateDir, st)
		}
		if running.Interface(label) != nil {
			return fmt.Errorf("the running configuration uses %s. Remove it there and commit first", label)
		}
		delete(st.Labels, label)
		st.NoteLabel(label, "", time.Now().UnixNano())
		return localstate.Save(d.lx.StateDir, st)
	}
	ports, err := d.lx.Ports(d.ctx)
	if err != nil {
		return err
	}
	var port *platform.Port
	for i := range ports {
		if ports[i].Name == device {
			port = &ports[i]
		}
	}
	if port == nil {
		return fmt.Errorf("there is no Ethernet interface with the name %s", device)
	}
	if isMgmt && port.Parent != "" {
		return fmt.Errorf("%s is a VLAN. A management interface must be an Ethernet interface", device)
	}
	for l, a := range st.Labels {
		if a.Device == device && l != label {
			if l == localstate.MgmtLabel {
				return errors.New("that is the management interface. It cannot have a different label")
			}
			return fmt.Errorf("%s already has the label %s", device, l)
		}
	}
	// A label is one interface. It moves to another only when the one that
	// had it is gone, as after a card was replaced.
	if was, ok := st.Labels[label]; ok && was.Device != "" && was.Device != device {
		for i := range ports {
			if ports[i].Name == was.Device {
				return fmt.Errorf("%s is the label of %s. Clear it there first", label, was.Device)
			}
		}
	}
	st.Labels[label] = localstate.Assignment{Device: port.Name, MAC: port.MAC}
	st.ClearAfter = without(st.ClearAfter, label) // given again: it stays
	st.NoteLabel(label, port.Name, time.Now().UnixNano())
	delete(st.Waiting, label)
	return localstate.Save(d.lx.StateDir, st)
}

func without(list []string, s string) []string {
	var out []string
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}

// clearGivenUp frees the labels of interfaces that were deleted, once the
// running configuration no longer uses them (D194).
func (d *daemon) clearGivenUp(st *localstate.State) {
	if len(st.ClearAfter) == 0 {
		return
	}
	running, err := d.store.Running()
	if err != nil {
		return
	}
	var keep []string
	for _, l := range st.ClearAfter {
		if running.Interface(l) != nil {
			keep = append(keep, l)
			continue
		}
		delete(st.Labels, l)
		st.NoteLabel(l, "", time.Now().UnixNano())
		log.Printf("label %s cleared: its interface was deleted", l)
	}
	st.ClearAfter = keep
	if err := localstate.Save(d.lx.StateDir, st); err != nil {
		log.Printf("clearing labels: %v", err)
	}
}

// vlanAdd makes a VLAN sub-interface on an Ethernet interface of this
// machine (D189). It is a device of its own from then on: unused until it
// is given a label, like an Ethernet interface.
func (d *daemon) vlanAdd(st *localstate.State, parent string, id int) (string, error) {
	if id < 1 || id > 4094 {
		return "", fmt.Errorf("the VLAN number must be 1 to 4094")
	}
	ports, err := d.lx.Ports(d.ctx)
	if err != nil {
		return "", err
	}
	found := false
	for _, p := range ports {
		found = found || (p.Name == parent && p.Parent == "")
	}
	if !found {
		return "", fmt.Errorf("there is no Ethernet interface with the name %s", parent)
	}
	for l, a := range st.Labels {
		if a.Device == parent && (l == localstate.MgmtLabel || localstate.IsMgmtMore(l)) {
			return "", fmt.Errorf("%s is a management interface. Make a VLAN on a data interface", parent)
		}
	}
	for _, v := range st.VLANs {
		if v.Parent == parent && v.ID == id {
			return "", fmt.Errorf("VLAN %d on %s already exists, as %s", id, parent, v.Device)
		}
	}
	name, err := d.lx.MakeVLAN(d.ctx, parent, id)
	if err != nil {
		return "", err
	}
	st.VLANs = append(st.VLANs, localstate.VLAN{Parent: parent, ID: id, Device: name})
	st.NoteVLAN(parent, id, false, time.Now().UnixNano())
	if err := localstate.Save(d.lx.StateDir, st); err != nil {
		return "", err
	}
	// Unused until it has a label. Before the first commit there is no
	// place for unused interfaces yet; the commit then puts it there.
	_ = d.lx.HoldPort(d.ctx, name)
	return name, nil
}

// vlanDelete removes a VLAN sub-interface that carries no label.
func (d *daemon) vlanDelete(st *localstate.State, device string) error {
	at := -1
	for i, v := range st.VLANs {
		if v.Device == device {
			at = i
		}
	}
	if at < 0 {
		return fmt.Errorf("%s is not a VLAN made on this gateway", device)
	}
	for l, a := range st.Labels {
		if a.Device == device {
			return fmt.Errorf("%s has the label %s. Remove the label first", device, l)
		}
	}
	if err := d.lx.RemoveMadeDevice(d.ctx, device); err != nil {
		return err
	}
	st.NoteVLAN(st.VLANs[at].Parent, st.VLANs[at].ID, true, time.Now().UnixNano())
	st.VLANs = append(st.VLANs[:at], st.VLANs[at+1:]...)
	return localstate.Save(d.lx.StateDir, st)
}

// startAPI starts vgw-api as its own user. Its listening socket is made
// here, where root can set who may connect to it, and handed over.
func startAPI(lx *platform.Linux, sup *supervise.Manager, apiUID, apiGID, webUID, webGID uint32) error {
	dir := lx.APIStateDir()
	if err := lx.OwnedDir(dir, apiUID, apiGID); err != nil {
		return err
	}
	ln, err := lx.ListenUnixFor(lx.APISocket(), webGID)
	if err != nil {
		return err
	}
	f, err := ln.File()
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	argv := []string{filepath.Join(filepath.Dir(self), "vgw-api"), "-web-uid", fmt.Sprint(webUID), "-dir", dir}
	sup.EnsureFunc("vgw-api", strings.Join(argv, " "), func() *exec.Cmd {
		return lx.ChildCommand(argv, []string{"PATH=/usr/sbin:/usr/bin"}, apiUID, apiGID, nil, []*os.File{f})
	})
	return nil
}

// watchCerts renews the gateway's certificates once a day when they are
// half way through their lives (D294), and restarts the process that uses
// one so that it takes the new one. Every minute it looks whether the web
// certificate still names the gateway: its host name, full name and
// management addresses, which DHCP or a commit may change (D355).
func (d *daemon) watchCerts(sup *supervise.Manager) {
	t := time.NewTicker(webNamesEvery)
	defer t.Stop()
	next := time.Now().Add(24 * time.Hour)
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-t.C:
		}
		if !time.Now().Before(next) {
			next = time.Now().Add(24 * time.Hour)
			d.renewCerts(sup)
		}
		d.refreshWebNames(true)
	}
}

// webNamesEvery is how often the web certificate's names are compared
// with the gateway's (D355).
const webNamesEvery = time.Minute

// webHost is what the gateway's own web certificate is to name now: the
// host name, the full name, and the addresses of every management
// interface (D355).
func (d *daemon) webHost() identity.Host {
	var h identity.Host
	h.Name, h.FQDN = d.lx.HostNames()
	st, err := localstate.Load(d.lx.StateDir)
	if err != nil {
		return identity.Host{}
	}
	var devices []string
	if m, ok := st.Management(); ok {
		devices = append(devices, m.Device)
	}
	_, more := st.ManagementMore()
	devices = append(devices, more...)
	for _, dev := range devices {
		h.Addrs = append(h.Addrs, d.lx.StableAddrs(dev)...)
	}
	return h
}

// refreshWebNames makes the gateway's own web certificate again, with the
// same key, when it does not name the gateway as it is now (D355), and
// with restart gives the web server the new one.
func (d *daemon) refreshWebNames(restart bool) {
	why, err := identity.RefreshWeb(d.lx.StateDir, d.webHost(), time.Now())
	if err != nil {
		log.Printf("web certificate: %v", err)
		return
	}
	if why == "" {
		return
	}
	if web, err := identity.WebCert(d.lx.StateDir); err == nil {
		log.Printf("the web interface's own certificate was made again, with the same key, as it no longer named the gateway (%s): now %s, valid until %s, fingerprint SHA-256 %s; a browser that was told to trust the old one asks again",
			why, strings.Join(append(append([]string(nil), web.DNSNames...), ipStrings(web.IPAddresses)...), ", "), web.NotAfter.Format("2006-01-02"), identity.Fingerprint(web))
	}
	if restart {
		d.refreshWeb(nil)
	}
}

func ipStrings(ips []net.IP) []string {
	var out []string
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// renewCerts renews what is due and says so in the log; with sup it
// restarts the cluster channel for a new gateway certificate and the web
// server for a new web certificate. Each certificate keeps its key.
func (d *daemon) renewCerts(sup *supervise.Manager) {
	// Not while a cluster's end writes a new CA and certificate (D361).
	d.mu.Lock()
	renewed, notes, err := identity.Renew(d.lx.StateDir, time.Now())
	d.mu.Unlock()
	if err != nil {
		log.Printf("certificate renewal: %v", err)
	}
	for _, n := range notes {
		log.Printf("certificate renewal: %s", n)
	}
	id, lerr := identity.Load(d.lx.StateDir)
	for _, r := range renewed {
		switch r {
		case identity.RenewedGateway:
			if lerr == nil {
				log.Printf("the gateway certificate was renewed, with the same key: valid until %s", id.Gateway.NotAfter.Format("2006-01-02"))
			}
			if sup != nil {
				sup.Restart(clusterProc)
			}
		case identity.RenewedWeb:
			if web, err := identity.WebCert(d.lx.StateDir); err == nil {
				log.Printf("the web interface's certificate was renewed, with the same key: valid until %s, fingerprint SHA-256 %s; a browser that was told to trust the old one asks again",
					web.NotAfter.Format("2006-01-02"), identity.Fingerprint(web))
			}
			if sup != nil {
				sup.Restart("vgw-web")
			}
		}
	}
}

// checkManagement finds what the management settings ask that this gateway
// cannot do now. In a cluster a member's management address cannot change:
// the other member reaches it by that address and admits only that
// address, and moving both in step is not built (SPEC §8.6, D174).
func (d *daemon) checkManagement(c *config.Config, st *localstate.State) []string {
	if c.System.Empty() || len(c.System.Addresses) == 0 || !d.cluster.clustered() {
		return nil
	}
	mgmt, ok := st.Management()
	if !ok {
		return nil
	}
	now, err := d.lx.ManagementNow(d.ctx, mgmt.Device)
	if err != nil {
		return []string{"Management: the gateway cannot read the current addresses: " + err.Error()}
	}
	want := map[string]bool{}
	for _, a := range c.System.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			want[p.String()] = true
		}
	}
	same := len(want) > 0
	for _, a := range now.Addrs {
		// Only the families the settings speak of are compared.
		for w := range want {
			if p, _ := netip.ParsePrefix(w); p.Addr().Is4() == a.Addr().Is4() && !want[a.String()] {
				same = false
			}
		}
	}
	have := map[string]bool{}
	for _, a := range now.Addrs {
		have[a.String()] = true
	}
	for w := range want {
		same = same && have[w]
	}
	if same {
		return nil
	}
	return []string{"Management: this gateway is a member of a cluster. You cannot change the management addresses of a member. " +
		"Leave the cluster on the two gateways, change the addresses, and make the cluster again"}
}

// bgpCounts carries the routing daemon's prefix counts to the answer.
func bgpCounts(in []engine.PrefixCount) []control.BGPPrefixCount {
	out := []control.BGPPrefixCount{}
	for _, c := range in {
		out = append(out, control.BGPPrefixCount{Family: c.Family, What: c.What, N: c.N})
	}
	return out
}
