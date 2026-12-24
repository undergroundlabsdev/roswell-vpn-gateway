// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/assetstore"
	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/ratelimit"
	"roswell-vpn-gateway/internal/supervise"
	"roswell-vpn-gateway/internal/trial"
)

// clusterCtl is vgwd's part in a cluster (SPEC §8.3, §8.4): it holds what
// the cluster channel's process must not (the one-time password, the CA's
// key, the identity files), decides the cluster mode, and starts and stops
// that process. It is cluster.Root on a gateway.
type clusterCtl struct {
	d        *daemon
	sup      *supervise.Manager
	uid, gid uint32

	mu       sync.Mutex
	password string         // the one-time password, in memory only, while a join is open
	fails    int            // wrong one-time passwords tried in the join that is open
	failsBy  map[string]int // of these, from each address (D363) and IPv6 /64 (D364)
	proofs   int            // proofs of this gateway's own made for the join that is open
	token    string
	timer    *time.Timer
	sock     *os.File // the cluster port, open while the mode is not disabled
	seen     struct {
		ok      bool
		at      time.Time
		release string
		detail  string
		sync    cluster.Sync
		// labels are the Outside and Inside labels the other member
		// carries on an interface, as it last told them; nil while it has
		// told none (a release before D197, or no visit yet).
		labels map[string]bool
		// accountsKeys: the other member knows the accounts' SSH keys, so
		// the numbers of sync count both (D362).
		accountsKeys bool
		// usedCodes: it takes the message that a code was used (D363).
		usedCodes bool
	}
	// diag: troubleshooting tools in flight between the members (D264).
	diag diagJobs
	// status: the other member's status, while an admin looks at it. It
	// is asked for when wanted and held in memory only (SPEC §8.2).
	status struct {
		wanted time.Time // until when it is wanted
		asked  time.Time // when the channel's process was last told to fetch it
		at     time.Time // when the last answer came
		ok     bool
		data   []byte
		detail string
	}
	// due: the other member is to be visited now, not at the next round;
	// dueTaken is when the channel's process last took that up.
	due      bool
	dueTaken time.Time
	// lastOK is when a visit to the other member last succeeded, and
	// started when vgwd started: how long the other member has been away
	// decides who signs the CRLs again (D342).
	lastOK, started time.Time
}

const clusterProc = "vgw-cluster"

// management returns the management interface's device and its addresses.
func (c *clusterCtl) management() (string, []netip.Prefix, error) {
	st, err := localstate.Load(c.d.lx.StateDir)
	if err != nil {
		return "", nil, err
	}
	mgmt, ok := st.Management()
	if !ok {
		return "", nil, errors.New("this gateway has no recorded management interface")
	}
	ports, err := c.d.lx.Ports(c.d.ctx)
	if err != nil {
		return "", nil, err
	}
	var out []netip.Prefix
	for _, p := range ports {
		if p.Name != mgmt.Device {
			continue
		}
		for _, a := range p.Addrs {
			if !a.Addr().IsLinkLocalUnicast() {
				out = append(out, a)
			}
		}
	}
	return mgmt.Device, out, nil
}

func (c *clusterCtl) me() (cluster.Member, bool, error) {
	id, err := identity.Load(c.d.lx.StateDir)
	if err != nil {
		return cluster.Member{}, false, err
	}
	_, addrs, err := c.management()
	if err != nil {
		return cluster.Member{}, false, err
	}
	name, _ := os.Hostname()
	m := cluster.Member{UUID: id.UUID, Name: name, Addresses: []string{}}
	for _, a := range addrs {
		m.Addresses = append(m.Addresses, a.Addr().String())
	}
	return m, id.HasCAKey, nil
}

// from says who may reach the cluster port, for the packet filter.
func (c *clusterCtl) from() ([]netip.Prefix, bool) {
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil {
		return nil, false
	}
	switch st.Mode {
	case cluster.ModeEstablish:
		_, addrs, _ := c.management()
		var out []netip.Prefix
		for _, a := range addrs {
			out = append(out, a.Masked())
		}
		return out, true
	case cluster.ModeClustered:
		var out []netip.Prefix
		if st.Peer != nil {
			for _, a := range cluster.Order(st.Peer.Addresses) {
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}
		// After "vgw rehome": the whole management network, until the
		// other member is reached again (SPEC §8.6).
		if st.Rehome {
			_, addrs, _ := c.management()
			for _, a := range addrs {
				out = append(out, a.Masked())
			}
			return out, true
		}
		return out, false
	}
	return nil, false
}

// atStart puts things in order after vgwd starts. A join that was open is
// over: the one-time password was in memory only.
func (c *clusterCtl) atStart() {
	c.mu.Lock()
	c.started = time.Now()
	c.mu.Unlock()
	if !c.openJoinsEnd() {
		return
	}
	c.sync(false)
}

// openJoinsEnd ends a join that was open when vgwd stopped, and goes on
// with a leave that was cut short (D365).
func (c *clusterCtl) openJoinsEnd() bool {
	// The control socket is open already.
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil {
		log.Printf("cluster: %v", err)
		return false
	}
	c.mu.Lock()
	opened := c.password != "" // since the start, by an admin
	c.mu.Unlock()
	if !opened && (st.Mode == cluster.ModeEstablish || st.Mode == cluster.ModeNewMember) {
		st.Mode, st.JoinAddress, st.Until = cluster.ModeDisabled, "", 0
		st.LastError = "the gateway restarted when a join was open. Start the join again"
		_ = cluster.SaveState(c.d.lx.StateDir, st)
	}
	if st.NewCA {
		if err := c.finishLeave(st); err != nil {
			log.Printf("cluster: this gateway left a cluster, and a new %s could still not be made: %v", identity.CAName, err)
		}
	}
	return true
}

// finishLeave gives a gateway that left a cluster its new ClusterCA, and
// then forgets that it was due; called with d.mu held.
func (c *clusterCtl) finishLeave(st *cluster.State) error {
	if err := c.newCA(); err != nil {
		return err
	}
	st.NewCA = false
	if err := cluster.SaveState(c.d.lx.StateDir, st); err != nil {
		return err
	}
	log.Printf("cluster: left; the gateway has a new %s and gateway certificate", identity.CAName)
	return nil
}

// sync starts, restarts or stops the cluster channel's process to fit the
// cluster mode. With refilter the packet filter is rendered again, since
// who may reach the cluster port follows the mode.
func (c *clusterCtl) sync(refilter bool) {
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil {
		log.Printf("cluster: %v", err)
		return
	}
	c.mu.Lock()
	if st.Mode == cluster.ModeDisabled {
		c.mu.Unlock()
		c.sup.Stop(clusterProc)
		c.mu.Lock()
		if c.sock != nil {
			c.sock.Close()
			c.sock = nil
		}
		c.password, c.token, c.fails, c.failsBy, c.proofs = "", "", 0, nil, 0
		c.mu.Unlock()
	} else {
		dev, addrs, err := c.management()
		if err == nil && c.sock == nil {
			ln, lerr := c.d.lx.ListenManagement(c.d.ctx, dev, cluster.Port)
			if lerr == nil {
				c.sock, lerr = ln.File()
				ln.Close()
			}
			err = lerr
		}
		sock := c.sock
		c.mu.Unlock()
		if err != nil {
			log.Printf("cluster: the channel cannot be started: %v", err)
			return
		}
		self, _ := os.Executable()
		argv := []string{filepath.Join(filepath.Dir(self), clusterProc)}
		switch st.Mode {
		case cluster.ModeEstablish:
			var nets []string
			for _, a := range addrs {
				nets = append(nets, a.Masked().String())
			}
			argv = append(argv, "-mode", "enrol", "-from", strings.Join(nets, ","))
		case cluster.ModeNewMember:
			argv = append(argv, "-mode", "join", "-join", st.JoinAddress, "-fingerprint", st.JoinCode)
		case cluster.ModeClustered:
			argv = append(argv, "-mode", "member", "-peer-uuid", st.Peer.UUID, "-peer-addrs", strings.Join(st.Peer.Addresses, ","))
			if st.Established {
				argv = append(argv, "-established")
			}
		}
		cert, key, ca := identity.Paths(c.d.lx.StateDir)
		// Each join is a start of its own, also when it is to the same
		// address as the one before: a process left over from a join that
		// failed must not be taken for the new one.
		procKey := fmt.Sprintf("%s #%d", strings.Join(argv, " "), st.Until)
		c.sup.EnsureFunc(clusterProc, procKey, func() *exec.Cmd {
			// Opened anew for every start: the certificate changes when a
			// new member joins, and a read moves the position in a file.
			files := []*os.File{sock}
			for _, p := range []string{cert, key, ca} {
				f, err := os.Open(p)
				if err != nil {
					log.Printf("cluster: %v", err)
				}
				files = append(files, f)
			}
			cmd := c.d.lx.ChildCommand(argv, []string{"PATH=/usr/sbin:/usr/bin"}, c.uid, c.gid, nil, files)
			supervise.CloseOnceStarted(cmd, files[1:])
			return cmd
		})
	}
	if refilter {
		go c.refilter()
	}
}

// refilter applies the running configuration again, which renders the
// packet filter with the cluster port open to whom the mode says.
func (c *clusterCtl) refilter() {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	running, err := c.d.store.Running()
	if err != nil {
		log.Printf("cluster: %v", err)
		return
	}
	st, err := localstate.Load(c.d.lx.StateDir)
	if err != nil {
		log.Printf("cluster: %v", err)
		return
	}
	if _, err := c.d.apply(running, st); err != nil {
		log.Printf("cluster: the packet filter could not be applied again: %v", err)
	}
}

// later runs sync a moment from now: the answer that is on its way to the
// other gateway must leave before the process that carries it is replaced.
func (c *clusterCtl) later() { time.AfterFunc(1500*time.Millisecond, func() { c.sync(true) }) }

func answer(v any) control.Response {
	b, err := json.Marshal(v)
	if err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true, Text: string(b)}
}

// fromAdmin answers root on the gateway's own console: status, establish,
// join, leave.
func (c *clusterCtl) fromAdmin(req control.Request) control.Response {
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil {
		return fail("%v", err)
	}
	var in struct {
		Password    string `json:"password"`
		Address     string `json:"address"`
		Fingerprint string `json:"fingerprint"`
		Keep        string `json:"keep"`
	}
	if req.Text != "" {
		if err := json.Unmarshal([]byte(req.Text), &in); err != nil {
			return fail("the gateway did not understand the request: %v", err)
		}
	}
	switch req.Sub {
	case "status":
		me, _, err := c.me()
		if err != nil {
			return fail("%v", err)
		}
		out := cluster.Status{State: *st, Me: me}
		if id, err := identity.Load(c.d.lx.StateDir); err == nil {
			out.Fingerprint = cluster.JoinCode(id.Gateway)
		}
		c.mu.Lock()
		// The number that the other member's is compared with.
		withKeys := c.seen.accountsKeys || st.Mode != cluster.ModeClustered
		if st.Mode == cluster.ModeClustered && !c.seen.at.IsZero() {
			out.PeerOK, out.PeerSeen, out.PeerRelease, out.PeerDetail = c.seen.ok, c.seen.at.Unix(), c.seen.release, c.seen.detail
			if c.seen.ok {
				out.PeerRevision, out.SyncAction, out.SyncResult = c.seen.sync.Revision, c.seen.sync.Action, c.seen.sync.Result
				out.PeerPKIRevision, out.PKIAction, out.PKIResult = c.seen.sync.PKIRevision, c.seen.sync.PKIAction, c.seen.sync.PKIResult
				out.PeerAccountsRevision, out.AccountsAction, out.AccountsResult = c.seen.sync.AccountsRevision, c.seen.sync.AccountsAction, c.seen.sync.AccountsResult
			}
		}
		c.mu.Unlock()
		out.Revision = c.d.store.Meta().Revision
		if pm, err := c.d.pkiSync.State(); err == nil {
			out.PKIRevision = pm.Revision
		}
		if am := c.d.accounts.state(withKeys); am != nil {
			out.AccountsKnown, out.AccountsRevision = true, am.Revision
		}
		return answer(out)

	case "resolve":
		// The two members both committed while they could not reach each
		// other: an admin says which configuration stays (D68).
		if st.Mode != cluster.ModeClustered {
			return fail("this gateway is not in a cluster")
		}
		c.mu.Lock()
		seen := c.seen
		c.mu.Unlock()
		config, certs, accts := seen.sync.Action == cluster.ActConflict, seen.sync.PKIAction == cluster.ActConflict, seen.sync.AccountsAction == cluster.ActConflict
		if !seen.ok || !(config || certs || accts) {
			return fail("there is nothing to select. The configurations, certificates and accounts of the two members are not in conflict, or the other member does not answer")
		}
		// One choice for both: a configuration goes with the PKI it names
		// certificates of. What does not differ is left alone.
		switch in.Keep {
		case "mine":
			// Its number goes past the other's, so that no revision
			// number stands for two configurations.
			if config {
				if err := c.d.store.Raise(seen.sync.Revision); err != nil {
					return fail("%v", err)
				}
			}
			if certs {
				if err := c.d.pkiSync.Raise(seen.sync.PKIRevision); err != nil {
					return fail("%v", err)
				}
			}
			if accts {
				if err := c.d.accounts.raise(seen.sync.AccountsRevision, seen.accountsKeys); err != nil {
					return fail("%v", err)
				}
			}
			c.mu.Lock()
			c.due = true
			c.mu.Unlock()
			log.Printf("cluster: an admin chose what this member holds (configuration: %v, certificates: %v, accounts: %v); the other member's is replaced", config, certs, accts)
		case "theirs":
			if config {
				if err := c.d.store.SetAdopt(true); err != nil {
					return fail("%v", err)
				}
			}
			if certs {
				if err := c.d.pkiSync.SetAdopt(true); err != nil {
					return fail("%v", err)
				}
			}
			if accts {
				if err := c.d.accounts.setAdopt(true, seen.accountsKeys); err != nil {
					return fail("%v", err)
				}
			}
			c.mu.Lock()
			c.due = true
			c.mu.Unlock()
			log.Printf("cluster: an admin chose what the other member holds (configuration: %v, certificates: %v, accounts: %v); this member's is replaced when it arrives", config, certs, accts)
		default:
			return fail("give the configuration that stays: mine or theirs")
		}
		return control.Response{OK: true, Text: "{}"}

	case "establish", "join":
		if st.Mode != cluster.ModeDisabled {
			return fail("the cluster mode is %s. A join starts from Disabled. To go back to Disabled, use \"vgw cluster leave\"", st.Mode)
		}
		if err := cluster.PasswordOK(in.Password); err != nil {
			return fail("%v", err)
		}
		next := &cluster.State{Mode: cluster.ModeEstablish, Until: time.Now().Add(cluster.EnrolTime).Unix()}
		if req.Sub == "join" {
			addr, err := netip.ParseAddr(strings.TrimSpace(in.Address))
			if err != nil {
				return fail("%q is not an IP address", in.Address)
			}
			_, own, err := c.management()
			if err != nil {
				return fail("%v", err)
			}
			if !cluster.InSubnets(addr, own) {
				var nets []string
				for _, p := range own {
					nets = append(nets, p.Masked().String())
				}
				return fail("%s is not a different address in the management network of this gateway (%s). The management interfaces of the two gateways must be in the same subnet",
					addr, strings.Join(nets, ", "))
			}
			code, err := cluster.NormalJoinCode(in.Fingerprint)
			if err != nil {
				return fail("%v", err)
			}
			next = &cluster.State{Mode: cluster.ModeNewMember, JoinAddress: addr.Unmap().String(), JoinCode: code, Until: time.Now().Add(2 * time.Minute).Unix()}
		}
		// A cluster is built on a CA that no other gateway ever had the key
		// of: whoever was a member before, with an earlier release too, or
		// holds a bundle of this gateway, is none of the new one (D361). A
		// new CA that is still due from a leave is made in either case.
		if req.Sub == "establish" || st.NewCA {
			if err := c.newCA(); err != nil {
				return fail("a new %s could not be made: %v", identity.CAName, err)
			}
		}
		if err := cluster.SaveState(c.d.lx.StateDir, next); err != nil {
			return fail("%v", err)
		}
		c.mu.Lock()
		c.password, c.fails, c.failsBy, c.token, c.proofs = in.Password, 0, nil, "", 0
		if c.timer != nil {
			c.timer.Stop()
		}
		// An open join ends by itself (D68).
		c.timer = time.AfterFunc(time.Until(time.Unix(next.Until, 0)), func() { c.expire(next.Mode) })
		c.mu.Unlock()
		c.sync(true)
		return answer(next)

	case "rehome":
		// The management addresses changed (SPEC §8.6, D238). Without an
		// address: the cluster port opens to the whole management network.
		// With one: it is the other member's only address from now on.
		// The members still know each other by their certificates.
		if st.Mode != cluster.ModeClustered || st.Peer == nil {
			return fail("this gateway is not in a cluster")
		}
		_, own, err := c.management()
		if err != nil {
			return fail("%v", err)
		}
		if in.Address == "" {
			st.Rehome = true
			if err := cluster.SaveState(c.d.lx.StateDir, st); err != nil {
				return fail("%v", err)
			}
			log.Printf("cluster: rehome: the cluster port is open to the management network until the other member is reached again")
			c.sync(true)
			return answer(st)
		}
		addr, err := netip.ParseAddr(in.Address)
		if err != nil || addr.Zone() != "" {
			return fail("%q is not an address", in.Address)
		}
		inside := false
		for _, p := range own {
			if p.Addr() == addr {
				return fail("%s is the own address of this gateway. Give the address of the other member", addr)
			}
			inside = inside || p.Masked().Contains(addr)
		}
		if !inside {
			return fail("%s is not in the management network of this gateway", addr)
		}
		st.Peer.Addresses = []string{addr.String()}
		if err := cluster.SaveState(c.d.lx.StateDir, st); err != nil {
			return fail("%v", err)
		}
		log.Printf("cluster: rehome: the other member is now looked for at %s", addr)
		c.sync(true)
		return answer(st)

	case "leave":
		// The other member holds the key of the CA they had in common: this
		// gateway uses it no longer (D361). That the new one is due is kept
		// with the state: vgwd may stop before it is made.
		left := &cluster.State{Mode: cluster.ModeDisabled, NewCA: st.NewCA || st.Mode == cluster.ModeClustered}
		if err := cluster.SaveState(c.d.lx.StateDir, left); err != nil {
			return fail("%v", err)
		}
		_ = c.d.store.SetAdopt(false)
		_ = c.d.pkiSync.SetAdopt(false)
		_ = c.d.accounts.setAdopt(false, true)
		c.mu.Lock()
		c.seen.at, c.due = time.Time{}, false
		c.seen.accountsKeys, c.seen.usedCodes = false, false
		c.mu.Unlock()
		c.sync(true)
		if left.NewCA {
			if err := c.finishLeave(left); err != nil {
				return fail("this gateway left the cluster, but a new %s could not be made: %v. The gateway tries again at the next start of the gateway service and when you use \"vgw cluster leave\"", identity.CAName, err)
			}
		}
		return answer(&cluster.State{Mode: cluster.ModeDisabled})
	}
	return fail("unknown cluster request %q", req.Sub)
}

// newCA gives this gateway a ClusterCA and a gateway certificate of its
// own; called with d.mu held, so not while a renewal writes the same files.
func (c *clusterCtl) newCA() error {
	return identity.NewClusterCA(c.d.lx.StateDir, time.Now())
}

// expire ends a join that is still open when its time is up.
func (c *clusterCtl) expire(mode string) { c.close(mode, "the time for the join expired") }

// close ends a join that is open, in this mode, without a cluster.
func (c *clusterCtl) close(mode, why string) {
	if err := c.change(mode, "", &cluster.State{Mode: cluster.ModeDisabled, LastError: why}); err != nil {
		return
	}
	log.Printf("cluster: %s", why)
	c.later()
}

// change replaces the cluster state for the cluster channel or a timer,
// which read it a while ago, unless an admin ended or began something
// meanwhile (D365): the mode, and the other member, must still be those.
func (c *clusterCtl) change(mode, peer string, next *cluster.State) error {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if err := c.still(mode, peer); err != nil {
		return err
	}
	return cluster.SaveState(c.d.lx.StateDir, next)
}

// still reports, with d.mu held, whether the cluster mode and the other
// member are these.
func (c *clusterCtl) still(mode, peer string) error {
	now, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil {
		return err
	}
	have := ""
	if now.Peer != nil {
		have = now.Peer.UUID
	}
	if now.Mode != mode || have != peer {
		return errors.New("the cluster mode was changed meanwhile")
	}
	return nil
}

// What the cluster channel's process may ask (S1, D296): askAlways at
// any time, during a join among others; askClustered only of a member of
// a cluster. Each is given the request and the cluster state.
type askFunc = func(*clusterCtl, control.Request, *cluster.State) control.Response

var askAlways = map[string]askFunc{
	cluster.AskInfo:         (*clusterCtl).askInfo,
	cluster.AskProof:        (*clusterCtl).askProof,
	cluster.AskVerify:       (*clusterCtl).askProof,
	cluster.AskRequest:      (*clusterCtl).askRequest,
	cluster.AskEnrol:        (*clusterCtl).askEnrol,
	cluster.AskInstall:      (*clusterCtl).askInstall,
	cluster.AskJoined:       (*clusterCtl).askJoined,
	cluster.AskCAKey:        (*clusterCtl).askCAKey,
	cluster.AskInstallCAKey: (*clusterCtl).askInstallCAKey,
	cluster.AskSeen:         (*clusterCtl).askSeen,
}

var askClustered = map[string]askFunc{
	cluster.AskDue:             (*clusterCtl).askDue,
	cluster.AskConfigOut:       (*clusterCtl).askConfigOut,
	cluster.AskConfigIn:        (*clusterCtl).askConfigIn,
	cluster.AskPKIOut:          (*clusterCtl).askPKIOut,
	cluster.AskPKIIn:           (*clusterCtl).askPKIIn,
	cluster.AskStatusOut:       (*clusterCtl).askStatusOut,
	cluster.AskAssetsWanted:    (*clusterCtl).askAssetsWanted,
	cluster.AskAssetOut:        (*clusterCtl).askAssetOut,
	cluster.AskAssetIn:         (*clusterCtl).askAssetIn,
	cluster.AskDiagWanted:      (*clusterCtl).askDiagWanted,
	cluster.AskDiagAnswer:      (*clusterCtl).askDiagAnswer,
	cluster.AskDiagStart:       (*clusterCtl).askDiagStart,
	cluster.AskDiagPoll:        (*clusterCtl).askDiagPoll,
	cluster.AskStatusWanted:    (*clusterCtl).askStatusWanted,
	cluster.AskPeerStatus:      (*clusterCtl).askPeerStatus,
	cluster.AskAccountsOut:     (*clusterCtl).askAccountsOut,
	cluster.AskAccountsIn:      (*clusterCtl).askAccountsIn,
	cluster.AskAccountsSynced:  (*clusterCtl).askAccountsSynced,
	cluster.AskPKISynced:       (*clusterCtl).askPKISynced,
	cluster.AskConfigSynced:    (*clusterCtl).askConfigSynced,
	cluster.AskUsedCodesWanted: (*clusterCtl).askUsedCodesWanted,
	cluster.AskUsedCodesSent:   (*clusterCtl).askUsedCodesSent,
	cluster.AskUsedCodesIn:     (*clusterCtl).askUsedCodesIn,
}

// fromProcess answers the cluster channel's process, on its own socket:
// the questions of cluster.Root and nothing else.
func (c *clusterCtl) fromProcess(req control.Request) control.Response {
	if req.Op != control.OpCluster {
		return fail("this socket is for the cluster channel only")
	}
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil {
		return fail("%v", err)
	}
	if ask := askAlways[req.Sub]; ask != nil {
		return ask(c, req, st)
	}
	if ask := askClustered[req.Sub]; ask != nil {
		if st.Mode != cluster.ModeClustered {
			return fail("this gateway is not in a cluster")
		}
		return ask(c, req, st)
	}
	return fail("%q is not a request that the cluster channel can make", req.Sub)
}

func (c *clusterCtl) askInfo(req control.Request, st *cluster.State) control.Response {
	me, hasKey, err := c.me()
	if err != nil {
		return fail("%v", err)
	}
	info := cluster.Info{Release: version, FIPS: c.d.lx.FIPS(), Me: me, HasCAKey: hasKey, Config: c.config(), PKI: c.pkiState(), Accounts: c.d.accounts.state(false), AccountsKeys: c.d.accounts.state(true), UsedCodes: true, Updates: c.d.updatesMember()}
	if ls, err := localstate.Load(c.d.lx.StateDir); err == nil && st.Mode == cluster.ModeClustered {
		info.Labels = map[string]cluster.LabelRec{}
		for l, r := range ls.SharedLabels() {
			info.Labels[l] = cluster.LabelRec{Device: r.Device, At: r.At, Gone: r.Gone}
		}
		info.VLANs = map[string]cluster.VLANRec{}
		for k, r := range ls.SharedVLANs() {
			info.VLANs[k] = cluster.VLANRec{Parent: r.Parent, Label: r.Label, ID: r.ID, At: r.At, Gone: r.Gone}
		}
	}
	return answer(info)

}

func (c *clusterCtl) askProof(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	joining := st.Mode == cluster.ModeEstablish || st.Mode == cluster.ModeNewMember
	var q cluster.ProofQuestion
	if err := read(&q); err != nil {
		return fail("%v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !joining || c.password == "" {
		return fail("no join is open on this gateway")
	}
	want := cluster.Proof(c.password, q.Exporter, q.ServerCert, q.Role)
	if req.Sub == cluster.AskProof {
		// Each side proves its own role only.
		if (st.Mode == cluster.ModeEstablish) != (q.Role == cluster.RoleEstablished) {
			return fail("this is not the role of this gateway")
		}
		// Each proof can be guessed at away from the gateway: no more
		// of them than a join can be tried (D293).
		if c.proofs++; c.proofs > cluster.EnrolAttempts {
			return fail("no more proofs are made for this join")
		}
		return answer(want)
	}
	if (st.Mode == cluster.ModeEstablish) != (q.Role == cluster.RoleNewMember) {
		return fail("this is not the role of the other gateway")
	}
	// One address uses up its own tries, not the new member's (D363). A
	// hello without a proof is no try: a former member that was not told
	// to leave sends one every few seconds.
	if len(q.Proof) == 0 {
		return fail("no proof came")
	}
	if st.Mode == cluster.ModeEstablish && c.failsBy[q.From] >= cluster.EnrolAttempts {
		return fail("too many wrong one-time passwords from this address")
	}
	network := ratelimit.Network(q.From)
	if st.Mode == cluster.ModeEstablish && network != "" && c.failsBy[network] >= cluster.EnrolNetwork {
		return fail("too many wrong one-time passwords came from the IPv6 network of this address. Join through the IPv4 address of the other gateway, or run establish there again")
	}
	if !cluster.SameProof(want, q.Proof) {
		if st.Mode == cluster.ModeEstablish {
			if c.failsBy == nil {
				c.failsBy = map[string]int{}
			}
			c.fails, c.failsBy[q.From] = c.fails+1, c.failsBy[q.From]+1
			if network != "" {
				c.failsBy[network]++
			}
			log.Printf("cluster: a join was tried from %s with a wrong one-time password (%d of %d from there, %d of %d in all)",
				q.From, c.failsBy[q.From], cluster.EnrolAttempts, c.fails, cluster.EnrolTotal)
			if c.fails >= cluster.EnrolTotal {
				c.password = ""
				go c.close(cluster.ModeEstablish, fmt.Sprintf("%d joins were tried with a wrong one-time password. This gateway does not accept a new member now", cluster.EnrolTotal))
			}
		}
		return fail("the proof does not match")
	}
	token := ""
	if st.Mode == cluster.ModeEstablish {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return fail("%v", err)
		}
		c.token = hex.EncodeToString(b)
		token = c.token
	}
	return answer(token)

}

func (c *clusterCtl) askRequest(req control.Request, st *cluster.State) control.Response {
	if st.Mode != cluster.ModeNewMember {
		return fail("this gateway is not joining a cluster")
	}
	csr, err := identity.NewRequest(c.d.lx.StateDir)
	if err != nil {
		return fail("%v", err)
	}
	return answer(csr)

}

func (c *clusterCtl) askEnrol(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var q cluster.EnrolQuestion
	if err := read(&q); err != nil {
		return fail("%v", err)
	}
	c.mu.Lock()
	ok := st.Mode == cluster.ModeEstablish && q.Token != "" && q.Token == c.token
	c.token = ""
	c.mu.Unlock()
	if !ok {
		return fail("no proof of the one-time password came before this request")
	}
	cert, ca, uuid, err := identity.IssueFor(c.d.lx.StateDir, q.CSR, time.Now())
	if err != nil {
		return fail("%v", err)
	}
	if uuid != q.Peer.UUID {
		return fail("the certificate request is for a different gateway than the gateway that said hello")
	}
	if err := c.change(cluster.ModeEstablish, "", &cluster.State{Mode: cluster.ModeClustered, Peer: &q.Peer, Established: true,
		CAKeyUntil: time.Now().Add(cluster.CAKeyWindow).Unix()}); err != nil {
		return fail("%v", err)
	}
	log.Printf("cluster: gateway %s (%s) joined as the second member", q.Peer.Name, q.Peer.UUID)
	// Its configuration is the cluster's: the new member takes it.
	c.d.mu.Lock()
	_ = c.d.store.SetAdopt(false)
	_ = c.d.pkiSync.SetAdopt(false)
	_ = c.d.accounts.setAdopt(false, true)
	c.d.mu.Unlock()
	c.mu.Lock()
	c.password = ""
	c.seen.at = time.Time{} // nothing is known of the new member yet
	c.seen.accountsKeys, c.seen.usedCodes = false, false
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
	c.later()
	return answer(cluster.Certificates{Cert: cert, CA: ca})

}

func (c *clusterCtl) askInstall(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var q cluster.InstallQuestion
	if err := read(&q); err != nil {
		return fail("%v", err)
	}
	if st.Mode != cluster.ModeNewMember {
		return fail("this gateway is not joining a cluster")
	}
	if err := c.install(q); err != nil {
		return fail("%v", err)
	}
	log.Printf("cluster: joined the cluster of gateway %s (%s)", q.Peer.Name, q.Peer.UUID)
	// The cluster's configuration takes the place of this gateway's
	// own when the other member brings it (SPEC §8.4 step 11).
	c.d.mu.Lock()
	err := c.d.store.SetAdopt(true)
	if err == nil {
		// And so do its certificates and its admin accounts.
		err = c.d.pkiSync.SetAdopt(true)
	}
	if err == nil {
		err = c.d.accounts.setAdopt(true, true)
	}
	c.d.mu.Unlock()
	if err != nil {
		log.Printf("cluster: %v", err)
	}
	c.mu.Lock()
	c.password = ""
	c.seen.at = time.Time{} // nothing is known of the new member yet
	c.seen.accountsKeys, c.seen.usedCodes = false, false
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
	return control.Response{OK: true}

}

// install makes this gateway a member with the certificate it was issued:
// not while a renewal writes the same files, nor after an admin left.
func (c *clusterCtl) install(q cluster.InstallQuestion) error {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if err := c.still(cluster.ModeNewMember, ""); err != nil {
		return err
	}
	if err := identity.Install(c.d.lx.StateDir, q.Cert, q.CA, time.Now()); err != nil {
		return err
	}
	return cluster.SaveState(c.d.lx.StateDir, &cluster.State{Mode: cluster.ModeClustered, Peer: &q.Peer})
}

func (c *clusterCtl) askJoined(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var why string
	_ = read(&why)
	// Nothing is on its way to the other gateway any more, so the
	// process is replaced, or stopped, at once.
	if why != "" && st.Mode == cluster.ModeNewMember {
		_ = c.change(cluster.ModeNewMember, "", &cluster.State{Mode: cluster.ModeDisabled, LastError: "the join did not succeed: " + why})
		log.Printf("cluster: the join did not succeed: %s", why)
	}
	go c.sync(true)
	return control.Response{OK: true}

}

func (c *clusterCtl) askCAKey(req control.Request, st *cluster.State) control.Response {
	if st.Mode != cluster.ModeClustered || !st.Established {
		return fail("this gateway does not give out the CA key")
	}
	// Only in the hour after the new member joined (D293).
	if time.Now().Unix() > st.CAKeyUntil {
		return fail("the gateway gives the CA key to a new member only in the first hour after it joined. Join the member again to give it the key")
	}
	key, err := identity.CAKey(c.d.lx.StateDir)
	if err != nil {
		return fail("%v", err)
	}
	return answer(key)

}

func (c *clusterCtl) askInstallCAKey(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var key []byte
	if err := read(&key); err != nil {
		return fail("%v", err)
	}
	if st.Mode != cluster.ModeClustered || st.Established {
		return fail("this gateway does not accept a CA key")
	}
	if err := identity.InstallCAKey(c.d.lx.StateDir, key); err != nil {
		return fail("%v", err)
	}
	log.Print("cluster: the cluster CA's key arrived from the other member")
	return control.Response{OK: true}

}

func (c *clusterCtl) askSeen(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var r cluster.SeenReport
	if err := read(&r); err != nil {
		return fail("%v", err)
	}
	c.mu.Lock()
	changed := c.seen.ok != r.OK || c.seen.at.IsZero()
	was := c.seen.sync
	c.seen.ok, c.seen.at, c.seen.release, c.seen.detail, c.seen.sync = r.OK, time.Now(), r.Peer.Release, r.Detail, r.Sync
	if r.OK {
		c.lastOK = c.seen.at
		c.seen.accountsKeys = r.Peer.AccountsKeys != nil
		c.seen.usedCodes = r.Peer.UsedCodes
	}
	if r.OK && r.Peer.Labels != nil {
		c.seen.labels = map[string]bool{}
		for l, rec := range r.Peer.Labels {
			if !rec.Gone {
				c.seen.labels[l] = true
			}
		}
	}
	c.mu.Unlock()
	// Its updates, for the order of the updates (D374).
	c.d.osup.heard(r.OK, r.Peer.Updates, time.Now())
	if r.OK && (r.Sync.Action != was.Action || r.Sync.Result != was.Result) {
		switch r.Sync.Action {
		case cluster.ActPush:
			log.Printf("cluster: configuration revision %d sent to the other member: %s", r.Sync.Revision, r.Sync.Result)
		case cluster.ActConflict:
			log.Printf("cluster: both members committed while apart (revision %d here, %d there); an admin must choose which configuration stays",
				c.d.store.Meta().Revision, r.Sync.Revision)
		case cluster.ActWait:
			log.Printf("cluster: the other member has a newer configuration (revision %d) and will bring it", r.Sync.Revision)
		}
	}
	if changed {
		if r.OK {
			log.Printf("cluster: the other member answers (release %s)", r.Peer.Release)
		} else {
			log.Printf("cluster: the other member does not answer: %s", r.Detail)
		}
	}
	// The other member's labels: the same ones go on this member's
	// interfaces of the same name (D197).
	if r.OK && st.Mode == cluster.ModeClustered && st.Peer != nil && r.Peer.Me.UUID == st.Peer.UUID && len(r.Peer.Labels)+len(r.Peer.VLANs) > 0 {
		if b, err := json.Marshal(map[string]any{"labels": r.Peer.Labels, "vlans": r.Peer.VLANs}); err == nil {
			if resp := c.d.locked(control.Request{Op: control.OpLabelsIn, Text: string(b)}); resp.Error != "" {
				log.Printf("cluster: labels of the other member: %s", resp.Error)
			}
		}
	}
	// The other member is reached again after "vgw rehome": the
	// opening to the whole management network closes by itself (D68).
	if r.OK && st.Mode == cluster.ModeClustered && st.Peer != nil && r.Peer.Me.UUID == st.Peer.UUID && st.Rehome {
		st.Rehome = false
		if err := c.change(cluster.ModeClustered, st.Peer.UUID, st); err == nil {
			log.Printf("cluster: the other member is reached again; the cluster port is open to its addresses only")
			c.later()
		}
	}
	// The other member tells all its management addresses; a change
	// is recorded, and the packet filter follows it.
	if r.OK && st.Mode == cluster.ModeClustered && st.Peer != nil && r.Peer.Me.UUID == st.Peer.UUID &&
		len(r.Peer.Me.Addresses) > 0 && strings.Join(r.Peer.Me.Addresses, ",") != strings.Join(st.Peer.Addresses, ",") {
		st.Peer.Addresses, st.Peer.Name = r.Peer.Me.Addresses, r.Peer.Me.Name
		if err := c.change(cluster.ModeClustered, st.Peer.UUID, st); err == nil {
			log.Printf("cluster: the other member's management addresses are now %s", strings.Join(st.Peer.Addresses, ", "))
			c.later()
		}
	}
	return control.Response{OK: true}
}

func (c *clusterCtl) askDue(req control.Request, st *cluster.State) control.Response {
	c.mu.Lock()
	due := c.due
	if due {
		c.due, c.dueTaken = false, time.Now()
	}
	c.mu.Unlock()
	return answer(due)

}

func (c *clusterCtl) askConfigOut(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	// A commit that still waits for its confirmation may be undone:
	// it is not sent before it stays.
	if m, _ := trial.Pending(c.d.lx.StateDir); m != nil {
		return fail("the last commit on this gateway is not confirmed yet")
	}
	var atLeast int
	_ = read(&atLeast)
	c.d.mu.Lock()
	err := c.d.store.AtLeast(atLeast)
	c.d.mu.Unlock()
	if err != nil {
		return fail("%v", err)
	}
	text, _ := c.d.store.RunningText()
	m := c.d.store.Meta()
	return answer(cluster.Bundle{Revision: m.Revision, Force: m.Force, Text: text, By: m.By})

}

func (c *clusterCtl) askConfigIn(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var b cluster.Bundle
	if err := read(&b); err != nil {
		return fail("%v", err)
	}
	result, err := c.take(b)
	if err != nil {
		log.Printf("cluster: the other member's configuration (revision %d) was not taken: %v", b.Revision, err)
		return fail("%v", err)
	}
	log.Printf("cluster: configuration revision %d taken from the other member and applied", b.Revision)
	// What was known from this member's own last visit is overtaken.
	c.mu.Lock()
	c.seen.sync = cluster.Sync{Action: cluster.ActNone, Revision: b.Revision}
	c.mu.Unlock()
	return answer(result)

}

func (c *clusterCtl) askPKIOut(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var atLeast int
	_ = read(&atLeast)
	c.d.mu.Lock()
	m, files, err := c.d.pkiSync.Out(atLeast)
	c.d.mu.Unlock()
	if err != nil {
		return fail("%v", err)
	}
	return answer(cluster.PKIBundle{Revision: m.Revision, Force: m.Force, Files: files})

}

func (c *clusterCtl) askPKIIn(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var b cluster.PKIBundle
	if err := read(&b); err != nil {
		return fail("%v", err)
	}
	result, err := c.takePKI(b)
	if err != nil {
		log.Printf("cluster: the other member's certificates (PKI revision %d) were not taken: %v", b.Revision, err)
		return fail("%v", err)
	}
	log.Printf("cluster: PKI revision %d taken from the other member (%d files)", b.Revision, len(b.Files))
	c.mu.Lock()
	c.seen.sync.PKIAction, c.seen.sync.PKIResult, c.seen.sync.PKIRevision = cluster.ActNone, "", b.Revision
	c.mu.Unlock()
	return answer(result)

}

func (c *clusterCtl) askStatusOut(req control.Request, st *cluster.State) control.Response {
	// This member's status for the other: what "vgw show status" and
	// "vgw show ports" tell here.
	status := c.d.locked(control.Request{Op: control.OpStatus})
	if !status.OK {
		return fail("%s", status.Error)
	}
	ports := c.d.locked(control.Request{Op: control.OpPorts})
	name, _ := os.Hostname()
	b, err := json.Marshal(control.MemberStatus{Name: name, Version: version, Status: status, Ports: ports.Ports})
	if err != nil {
		return fail("%v", err)
	}
	return answer(b)

}

func (c *clusterCtl) askAssetsWanted(req control.Request, st *cluster.State) control.Response {
	// The pictures the configuration in force names and this member
	// does not have: they are asked of the other member (D241).
	wanted := []string{}
	if run, err := c.d.store.Running(); err == nil {
		for _, which := range []string{"background", "logo"} {
			if h := run.LoginImages[which]; h != "" && assetstore.Valid(h) && !c.d.assets.Has(h) {
				wanted = append(wanted, h)
			}
		}
	}
	return answer(wanted)

}

func (c *clusterCtl) askAssetOut(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var hash string
	if err := read(&hash); err != nil {
		return fail("%v", err)
	}
	// Only a picture a configuration of this member names is given.
	named := false
	for _, get := range []func() (*config.Config, error){c.d.store.Running, c.d.store.Candidate} {
		if cfg, err := get(); err == nil {
			for _, h := range cfg.LoginImages {
				named = named || h == hash
			}
		}
	}
	data, err := c.d.assets.Get(hash)
	if !named || err != nil {
		return fail("that picture is not on this member")
	}
	return answer(data)

}

func (c *clusterCtl) askAssetIn(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var in cluster.Asset
	if err := read(&in); err != nil {
		return fail("%v", err)
	}
	if err := c.d.assets.Take(in.Hash, in.Data); err != nil {
		return fail("%v", err)
	}
	log.Printf("cluster: picture %s of the login page taken from the other member", in.Hash[:12])
	return control.Response{OK: true}

}

func (c *clusterCtl) askDiagWanted(req control.Request, st *cluster.State) control.Response {
	return answer(c.diag.next())

}

func (c *clusterCtl) askDiagAnswer(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var a cluster.DiagAnswer
	if err := read(&a); err != nil {
		return fail("%v", err)
	}
	c.diag.answered(a)
	return control.Response{OK: true}

}

func (c *clusterCtl) askDiagStart(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	if st.Mode != cluster.ModeClustered {
		return fail("this gateway is not in a cluster")
	}
	var request []byte
	if err := read(&request); err != nil {
		return fail("%v", err)
	}
	var q control.DiagRequest
	if err := json.Unmarshal(request, &q); err != nil {
		return fail("the gateway did not understand the request")
	}
	return answer(c.diag.start(func() []byte {
		// Run here as one of this gateway's own, with the same checks.
		log.Printf("troubleshooting: %s asked by the other member of the cluster", q.Tool)
		b, _ := json.Marshal(c.d.diag(control.Request{Op: control.OpDiag, Diag: &q}))
		return b
	}))

}

func (c *clusterCtl) askDiagPoll(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var id int
	if err := read(&id); err != nil {
		return fail("%v", err)
	}
	return answer(c.diag.poll(id))

}

func (c *clusterCtl) askStatusWanted(req control.Request, st *cluster.State) control.Response {
	c.mu.Lock()
	now := time.Now()
	want := now.Before(c.status.wanted) && now.Sub(c.status.at) > statusFresh && now.Sub(c.status.asked) > 2*time.Second
	if want {
		c.status.asked = now
	}
	c.mu.Unlock()
	return answer(want)

}

func (c *clusterCtl) askPeerStatus(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var ps cluster.PeerStatus
	if err := read(&ps); err != nil {
		return fail("%v", err)
	}
	c.mu.Lock()
	c.status.at, c.status.ok, c.status.data, c.status.detail = time.Now(), ps.OK, ps.Data, ps.Detail
	c.mu.Unlock()
	return control.Response{OK: true}

}

func (c *clusterCtl) askAccountsOut(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var q cluster.AccountsOutQuestion
	_ = read(&q)
	b, err := c.d.accounts.out(q.AtLeast, q.WithKeys)
	if err != nil {
		return fail("%v", err)
	}
	return answer(b)

}

func (c *clusterCtl) askAccountsIn(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var b cluster.AccountsBundle
	if err := read(&b); err != nil {
		return fail("%v", err)
	}
	if _, err := c.d.accounts.take(b); err != nil {
		log.Printf("cluster: the other member's accounts (revision %d) were not taken: %v", b.Revision, err)
		return fail("%v", err)
	}
	name, _ := os.Hostname()
	log.Printf("cluster: admin accounts revision %d taken from the other member", b.Revision)
	c.mu.Lock()
	c.seen.sync.AccountsAction, c.seen.sync.AccountsResult, c.seen.sync.AccountsRevision = cluster.ActNone, "", b.Revision
	c.mu.Unlock()
	return answer("taken on " + name)

}

func (c *clusterCtl) askAccountsSynced(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var q cluster.AccountsSyncedQuestion
	if err := read(&q); err != nil {
		return fail("%v", err)
	}
	if err := c.d.accounts.synced(q.Hash, q.WithKeys); err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true}

}

func (c *clusterCtl) askPKISynced(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var hash string
	if err := read(&hash); err != nil {
		return fail("%v", err)
	}
	if err := c.d.pkiSync.SetSynced(hash); err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true}

}

func (c *clusterCtl) askConfigSynced(req control.Request, st *cluster.State) control.Response {
	read := func(v any) error { return json.Unmarshal([]byte(req.Text), v) }
	var hash string
	if err := read(&hash); err != nil {
		return fail("%v", err)
	}
	c.d.mu.Lock()
	err := c.d.store.SetSynced(hash)
	c.d.mu.Unlock()
	if err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true}
}

// config is what this member tells the other about its configuration.
func (c *clusterCtl) config() cluster.ConfigState {
	m := c.d.store.Meta()
	_, hash := c.d.store.RunningText()
	return cluster.ConfigState{Revision: m.Revision, Hash: hash, Synced: m.Synced, Adopt: m.Adopt, Force: m.Force}
}

const (
	// The other member's status is fetched again when it is older than this
	// and still wanted; an admin's request keeps it wanted for a while.
	statusFresh  = 4 * time.Second
	statusWanted = 30 * time.Second
	statusWait   = 5 * time.Second
)

// peerExpiry is what the other member's last status said expires there
// (D317), when it is at most an hour old, with that member's name. It
// does not wait: it only says the status is wanted, so that the channel's
// process fetches it for the next look.
func (c *clusterCtl) peerExpiry() (string, []control.Expiry) {
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil || st.Mode != cluster.ModeClustered || st.Peer == nil {
		return "", nil
	}
	c.mu.Lock()
	c.status.wanted = time.Now().Add(statusWanted)
	s := c.status
	c.mu.Unlock()
	if !s.ok || s.at.IsZero() || time.Since(s.at) > time.Hour {
		return "", nil
	}
	var m control.MemberStatus
	if json.Unmarshal(s.data, &m) != nil {
		return "", nil
	}
	return st.Peer.Name, m.Status.Expiry
}

// peerStatus answers an admin who looks at the other member's status. It
// says the status is wanted and waits a short while for an answer that is
// fresh; the channel's process fetches it.
func (c *clusterCtl) peerStatus() control.Response {
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil || st.Mode != cluster.ModeClustered || st.Peer == nil {
		return fail("this gateway is not in a cluster")
	}
	start := time.Now()
	for {
		c.mu.Lock()
		c.status.wanted = time.Now().Add(statusWanted)
		s := c.status
		c.mu.Unlock()
		// Fresh enough, or an answer that came after this request.
		if !s.at.IsZero() && (time.Since(s.at) < 2*statusFresh || s.at.After(start)) {
			if !s.ok {
				return fail("%s does not give its status: %s", st.Peer.Name, s.detail)
			}
			var m control.MemberStatus
			if err := json.Unmarshal(s.data, &m); err != nil {
				return fail("the status of %s was not understood: %v", st.Peer.Name, err)
			}
			m.Age = int(time.Since(s.at).Seconds())
			return control.Response{OK: true, Member: &m}
		}
		if time.Since(start) > statusWait {
			return fail("%s did not give its status yet. It is possible that the cluster channel is down (see the Cluster page)", st.Peer.Name)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// diagJobs are the troubleshooting tools in flight between the members
// (D264): those an admin here asked of the other member, and those the
// other member asked of this one.
type diagJobs struct {
	mu   sync.Mutex
	last int
	out  map[int]*diagOut // waiting for the other member
	in   map[int]*diagIn  // running here for the other member
}

type diagOut struct {
	request []byte
	taken   bool
	done    chan cluster.DiagAnswer
}

type diagIn struct {
	done bool
	data []byte
	at   time.Time
}

func (j *diagJobs) id() int {
	j.last++
	return j.last
}

// next hands the channel's process a tool to run on the other member.
func (j *diagJobs) next() cluster.DiagJob {
	j.mu.Lock()
	defer j.mu.Unlock()
	for id, o := range j.out {
		if !o.taken {
			o.taken = true
			return cluster.DiagJob{ID: id, Request: o.request}
		}
	}
	return cluster.DiagJob{}
}

func (j *diagJobs) answered(a cluster.DiagAnswer) {
	j.mu.Lock()
	o := j.out[a.ID]
	delete(j.out, a.ID)
	j.mu.Unlock()
	if o != nil {
		o.done <- a
	}
}

// start runs a tool for the other member and returns the number to ask
// after it by.
func (j *diagJobs) start(run func() []byte) int {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.in == nil {
		j.in = map[int]*diagIn{}
	}
	// What nobody asked after is forgotten.
	for id, in := range j.in {
		if time.Since(in.at) > 10*time.Minute {
			delete(j.in, id)
		}
	}
	id, in := j.id(), &diagIn{at: time.Now()}
	j.in[id] = in
	go func() {
		data := run()
		j.mu.Lock()
		in.done, in.data = true, data
		j.mu.Unlock()
	}()
	return id
}

func (j *diagJobs) poll(id int) cluster.DiagPoll {
	j.mu.Lock()
	defer j.mu.Unlock()
	in := j.in[id]
	if in == nil {
		// Not known here (vgwd started again): ended, with nothing.
		b, _ := json.Marshal(fail("the answer of the tool was lost. Try again"))
		return cluster.DiagPoll{Done: true, Data: b}
	}
	if !in.done {
		return cluster.DiagPoll{}
	}
	delete(j.in, id)
	return cluster.DiagPoll{Done: true, Data: in.data}
}

// peerDiag has the other member of the cluster run a troubleshooting tool
// and waits for its answer.
func (c *clusterCtl) peerDiag(req control.Request) control.Response {
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil || st.Mode != cluster.ModeClustered || st.Peer == nil {
		return fail("this gateway is not in a cluster")
	}
	if req.Diag == nil {
		return fail("no tool was named")
	}
	request, err := json.Marshal(req.Diag)
	if err != nil {
		return fail("%v", err)
	}
	o := &diagOut{request: request, done: make(chan cluster.DiagAnswer, 1)}
	j := &c.diag
	j.mu.Lock()
	if j.out == nil {
		j.out = map[int]*diagOut{}
	}
	id := j.id()
	j.out[id] = o
	j.mu.Unlock()
	drop := func() {
		j.mu.Lock()
		delete(j.out, id)
		j.mu.Unlock()
	}
	// The channel's process asks for work a few times a second.
	picked := time.After(10 * time.Second)
	limit := time.After(3 * time.Minute)
	for {
		select {
		case a := <-o.done:
			if !a.OK {
				return fail("%s did not run the tool: %s", st.Peer.Name, a.Detail)
			}
			var resp control.Response
			if err := json.Unmarshal(a.Data, &resp); err != nil {
				return fail("the answer of %s was not understood: %v", st.Peer.Name, err)
			}
			return resp
		case <-picked:
			j.mu.Lock()
			taken := o.taken
			j.mu.Unlock()
			if !taken {
				drop()
				return fail("the cluster channel is not running. The gateway cannot ask %s (see the Cluster page)", st.Peer.Name)
			}
		case <-limit:
			drop()
			return fail("%s did not answer in time", st.Peer.Name)
		}
	}
}

// pkiState is what this member tells the other about its PKI.
func (c *clusterCtl) pkiState() cluster.ConfigState {
	m, err := c.d.pkiSync.State()
	if err != nil {
		// A PKI that cannot be read is not offered and not replaced
		// unasked: it looks changed, with a hash no member has.
		log.Printf("cluster: the PKI cannot be read: %v", err)
		return cluster.ConfigState{Hash: "unreadable", Synced: "-"}
	}
	return cluster.ConfigState{Revision: m.Revision, Hash: m.Hash, Synced: m.Synced, Adopt: m.Adopt, Force: m.Force}
}

// takePKI replaces this member's PKI by the other's, whole. It is not
// taken when this member's PKI has changed since the two held the same,
// unless an admin chose. The running configuration is then applied again,
// so that the IKE daemons hold the certificates and revocation lists as
// they now are.
func (c *clusterCtl) takePKI(b cluster.PKIBundle) (string, error) {
	d := c.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if m, _ := trial.Pending(d.lx.StateDir); m != nil {
		return "", errors.New("a commit on this member is not confirmed yet")
	}
	m, err := d.pkiSync.State()
	if err != nil {
		return "", err
	}
	if !(m.Adopt || b.Force || m.Hash == m.Synced) {
		return "", errors.New("the certificates of this member changed after the two members had the same certificates. On the Cluster page, select the certificates that stay")
	}
	was := d.revoked()
	if err := d.pkiSync.Take(b.Files, b.Revision); err != nil {
		return "", err
	}
	name := "this member"
	if running, err := d.store.Running(); err == nil {
		name = running.GatewayName()
		// A certificate of the web interface may have come with it (D346).
		d.refreshWeb(running)
		if usesCertificates(running) {
			st, err := localstate.Load(d.lx.StateDir)
			if err == nil {
				_, err = d.apply(running, st)
			}
			// What was revoked on the other member has no tunnel here
			// either (D361).
			for _, l := range d.closeRevoked(was) {
				log.Printf("cluster: after the PKI arrived: %s", l)
			}
			if err != nil {
				// The PKI is in place; what runs is as it was before.
				log.Printf("cluster: after the PKI arrived the running configuration could not be applied again: %v", err)
				return fmt.Sprintf("taken on %s, but its VPN Connections could not be loaded again: %v", name, err), nil
			}
		}
	}
	return "taken on " + name, nil
}

// usesCertificates reports whether a VPN Connection that is built on this
// gateway authenticates either end by certificate.
func usesCertificates(c *config.Config) bool {
	for i := range c.VPNConnections {
		v := &c.VPNConnections[i]
		if !v.Unplaced() && (v.Auth.Local.Method == "certificate" || v.Auth.Peer.Method == "certificate") {
			return true
		}
	}
	return false
}

// take makes the other member's configuration the running one here: it is
// checked as this gateway's view of the file, applied, and stored byte for
// byte. It is not taken when this member has a commit of its own that the
// other does not have, unless an admin chose.
func (c *clusterCtl) take(b cluster.Bundle) (string, error) {
	d := c.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if m, _ := trial.Pending(d.lx.StateDir); m != nil {
		return "", errors.New("a commit on this member is not confirmed yet")
	}
	meta := d.store.Meta()
	_, hash := d.store.RunningText()
	if !(meta.Adopt || b.Force || hash == meta.Synced) {
		return "", errors.New("this member committed its own changes after the two members had the same configuration. On the Cluster page, select the configuration that stays")
	}
	old, err := d.store.Running()
	if err != nil {
		return "", err
	}
	// A member that is no longer itself gets no further than one that sends
	// nonsense (D363).
	err = config.Syntax(b.Text)
	var next *config.Config
	if err == nil {
		next, err = config.ParseFor(b.Text, old.Gateway(), old.GatewayName())
	}
	if err != nil {
		return "", fmt.Errorf("it cannot be read here: %w", err)
	}
	st, err := localstate.Load(d.lx.StateDir)
	if err != nil {
		return "", err
	}
	name := old.GatewayName()
	if ps := d.check(next, st); len(ps) > 0 {
		return "", fmt.Errorf("it has problems on %s, and nothing was changed there: %s", name, strings.Join(ps, "; "))
	}
	if _, err := d.apply(next, st); err != nil {
		msg := fmt.Sprintf("it could not be applied on %s: %v", name, err)
		if _, rerr := d.apply(old, st); rerr != nil {
			msg += fmt.Sprintf(". The return to the configuration before also failed: %v", rerr)
		} else {
			msg += ". The configuration before was applied again"
		}
		return "", errors.New(msg)
	}
	if err := d.store.Take(b.Text, b.Revision, time.Now(), takenBy(d.lx.StateDir, b.By)); err != nil {
		return "", fmt.Errorf("the configuration was applied on %s, but it could not be stored: %w", name, err)
	}
	return fmt.Sprintf("applied on %s", name), nil
}

// members names the gateways of the cluster, this one first; none on a
// gateway by itself.
func (c *clusterCtl) members(own, ownName string) []control.Member {
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil || st.Mode != cluster.ModeClustered || st.Peer == nil {
		return nil
	}
	return []control.Member{{UUID: own, Name: ownName, Own: true}, {UUID: st.Peer.UUID, Name: st.Peer.Name}}
}

// clustered reports whether this gateway is a member of a cluster.
func (c *clusterCtl) clustered() bool {
	st, err := cluster.LoadState(c.d.lx.StateDir)
	return err == nil && st.Mode == cluster.ModeClustered
}

// committed is called after a commit, without the daemon's lock: the
// other member is visited now, and what it did with the configuration is
// told in the commit's report (SPEC §8.2).
func (c *clusterCtl) committed(onTrial bool) []string {
	if !c.clustered() {
		return nil
	}
	if onTrial {
		return []string{"The other member of the cluster gets this configuration when the commit is confirmed."}
	}
	c.mu.Lock()
	c.due = true
	c.mu.Unlock()
	start := time.Now()
	for time.Since(start) < 30*time.Second {
		time.Sleep(250 * time.Millisecond)
		c.mu.Lock()
		taken, seen := c.dueTaken, c.seen
		c.mu.Unlock()
		if !taken.After(start) || !seen.at.After(taken) {
			continue
		}
		switch {
		case !seen.ok:
			return []string{"The other member of the cluster does not answer (" + seen.detail + "). It gets this configuration when it answers again."}
		case seen.sync.Action == cluster.ActPush && strings.HasPrefix(seen.sync.Result, "applied"):
			return []string{"The other member of the cluster: " + seen.sync.Result + "."}
		case seen.sync.Action == cluster.ActPush:
			return []string{"THE OTHER MEMBER OF THE CLUSTER DID NOT TAKE THIS CONFIGURATION: " + seen.sync.Result + ". The two members are now different. See the Cluster page."}
		case seen.sync.Action == cluster.ActConflict:
			return []string{"THE OTHER MEMBER OF THE CLUSTER COMMITTED ITS OWN CHANGES. The two configurations are different and nothing was sent. On the Cluster page, select the configuration that stays."}
		case seen.sync.Action == cluster.ActNone:
			return []string{"The other member of the cluster already has this configuration."}
		}
		return []string{"The other member of the cluster did not take this configuration yet. See the Cluster page."}
	}
	return []string{"The other member of the cluster did not tell yet what it did with this configuration. See the Cluster page."}
}

// refusedThere says what the other member would refuse of a configuration
// that is accepted here: two secrets that must differ and are the same, when
// it is of a release before 1.12 or has not said since the start of vgwd
// (D365). The commit is refused then, or the two members would differ. It
// tells whoever typed one of the two that it is the other, at the price of
// committing every wrong guess; the other member's own refusal, which the
// commit reported, told the same.
func (c *clusterCtl) refusedThere(cfg *config.Config) []string {
	if c == nil {
		return nil
	}
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil || st.Mode != cluster.ModeClustered || st.Peer == nil {
		return nil
	}
	c.mu.Lock()
	takes, release := !c.seen.at.IsZero() && c.seen.usedCodes, c.seen.release
	c.mu.Unlock()
	if takes {
		return nil
	}
	if release == "" {
		release = "that is not known now"
	}
	ps := cfg.SameTypedSecrets()
	for i := range ps {
		ps[i] += " (" + st.Peer.Name + ", of release " + release + ", will refuse it, and the two members will be different)"
	}
	return ps
}

// nudge has the other member visited now.
// lacking returns those of the labels that the other member carries on no
// interface, and that member's name. It returns nothing when this gateway
// is in no cluster or the other member has not told its labels.
func (c *clusterCtl) lacking(labels []string) (missing []string, peer string) {
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil || st.Mode != cluster.ModeClustered || st.Peer == nil {
		return nil, ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.seen.ok || c.seen.labels == nil {
		return nil, ""
	}
	for _, l := range labels {
		if !c.seen.labels[l] {
			missing = append(missing, l)
		}
	}
	return missing, st.Peer.Name
}

func (c *clusterCtl) nudge() {
	c.mu.Lock()
	c.due = true
	c.mu.Unlock()
}
