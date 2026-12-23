// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// vgw-cluster is the cluster channel's process (SPEC §8.3). vgwd starts it
// as its own unprivileged user, only on a gateway that is forming or is in
// a cluster, and hands it the listening port and the gateway certificate
// as open files. It holds no secret of the cluster: the one-time password,
// the CA's key and the identity files stay with vgwd, which it asks over a
// socket of its own.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/complete"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/plain"
	"roswell-vpn-gateway/internal/platform"
)

var version = "dev"

// root asks vgwd, which is cluster.Root on a gateway.
type root struct{ socket string }

func (r root) ask(sub string, in, out any) error { return r.askFor(sub, in, out, time.Minute) }

func (r root) askFor(sub string, in, out any, wait time.Duration) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	resp, err := control.Call(r.socket, control.Request{Op: control.OpCluster, Sub: sub, Text: string(b)}, wait)
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal([]byte(resp.Text), out)
}

func (r root) Info() (i cluster.Info, err error) { err = r.ask(cluster.AskInfo, nil, &i); return }

func (r root) Proof(exp []byte, cert, role string) (out []byte, err error) {
	err = r.ask(cluster.AskProof, cluster.ProofQuestion{Exporter: exp, ServerCert: cert, Role: role}, &out)
	return
}

func (r root) Verify(exp []byte, cert, role string, proof []byte, from string) (token string, err error) {
	err = r.ask(cluster.AskVerify, cluster.ProofQuestion{Exporter: exp, ServerCert: cert, Role: role, Proof: proof, From: from}, &token)
	return
}

func (r root) Request() (csr []byte, err error) { err = r.ask(cluster.AskRequest, nil, &csr); return }

func (r root) Enrol(token string, csr []byte, peer cluster.Member) ([]byte, []byte, error) {
	var out cluster.Certificates
	err := r.ask(cluster.AskEnrol, cluster.EnrolQuestion{Token: token, CSR: csr, Peer: peer}, &out)
	return out.Cert, out.CA, err
}

func (r root) Install(cert, ca []byte, peer cluster.Member) error {
	return r.ask(cluster.AskInstall, cluster.InstallQuestion{Certificates: cluster.Certificates{Cert: cert, CA: ca}, Peer: peer}, nil)
}

func (r root) CAKey() (key []byte, err error) { err = r.ask(cluster.AskCAKey, nil, &key); return }
func (r root) InstallCAKey(key []byte) error  { return r.ask(cluster.AskInstallCAKey, key, nil) }
func (r root) Seen(ok bool, peer cluster.Info, detail string, sync cluster.Sync) error {
	return r.ask(cluster.AskSeen, cluster.SeenReport{OK: ok, Peer: peer, Detail: detail, Sync: sync}, nil)
}

func (r root) ConfigOut(atLeast int) (b cluster.Bundle, err error) {
	err = r.ask(cluster.AskConfigOut, atLeast, &b)
	return
}

func (r root) ConfigIn(b cluster.Bundle) (result string, err error) {
	err = r.askFor(cluster.AskConfigIn, b, &result, 5*time.Minute)
	return
}

func (r root) ConfigSynced(hash string) error { return r.ask(cluster.AskConfigSynced, hash, nil) }

func (r root) PKIOut(atLeast int) (b cluster.PKIBundle, err error) {
	err = r.ask(cluster.AskPKIOut, atLeast, &b)
	return
}

func (r root) PKIIn(b cluster.PKIBundle) (result string, err error) {
	err = r.ask(cluster.AskPKIIn, b, &result)
	return
}

func (r root) PKISynced(hash string) error { return r.ask(cluster.AskPKISynced, hash, nil) }

func (r root) AccountsOut(atLeast int, withKeys bool) (b cluster.AccountsBundle, err error) {
	err = r.ask(cluster.AskAccountsOut, cluster.AccountsOutQuestion{AtLeast: atLeast, WithKeys: withKeys}, &b)
	return
}

func (r root) AccountsIn(b cluster.AccountsBundle) (result string, err error) {
	err = r.ask(cluster.AskAccountsIn, b, &result)
	return
}

func (r root) AccountsSynced(hash string, withKeys bool) error {
	return r.ask(cluster.AskAccountsSynced, cluster.AccountsSyncedQuestion{Hash: hash, WithKeys: withKeys}, nil)
}

func (r root) StatusOut() (b []byte, err error) { err = r.ask(cluster.AskStatusOut, nil, &b); return }

func (r root) AssetsWanted() (l []string, err error) {
	err = r.ask(cluster.AskAssetsWanted, nil, &l)
	return
}

func (r root) AssetOut(hash string) (b []byte, err error) {
	err = r.ask(cluster.AskAssetOut, hash, &b)
	return
}

func (r root) AssetIn(a cluster.Asset) error { return r.ask(cluster.AskAssetIn, a, nil) }

// DiagOut has vgwd run a troubleshooting tool for the other member (D264):
// it is started, and asked after until it has ended, so that vgwd's
// answers to this process stay short.
func (r root) DiagOut(request []byte) ([]byte, error) {
	var id int
	if err := r.ask(cluster.AskDiagStart, request, &id); err != nil {
		return nil, err
	}
	for end := time.Now().Add(2 * time.Minute); time.Now().Before(end); {
		time.Sleep(200 * time.Millisecond)
		var p cluster.DiagPoll
		if err := r.ask(cluster.AskDiagPoll, id, &p); err != nil {
			return nil, err
		}
		if p.Done {
			return p.Data, nil
		}
	}
	return nil, errors.New("the tool did not stop in the time limit")
}

func (r root) UsedCodesIn(used []cluster.UsedCode) error {
	return r.ask(cluster.AskUsedCodesIn, used, nil)
}

// statusWanted asks whether an admin wants the other member's status now.
func (r root) statusWanted() (yes bool) { _ = r.ask(cluster.AskStatusWanted, nil, &yes); return }

// due asks whether vgwd wants the other member visited now.
func (r root) due() (yes bool) { _ = r.ask(cluster.AskDue, nil, &yes); return }

func main() {
	mode := flag.String("mode", "", "enrol (wait for the new member), join (be the new member) or member (in a cluster)")
	join := flag.String("join", "", "join: the established gateway's address")
	code := flag.String("fingerprint", "", "join: the fingerprint of the established gateway's certificate, as the admin typed it")
	peerUUID := flag.String("peer-uuid", "", "member: the other member's gateway UUID")
	peerAddrs := flag.String("peer-addrs", "", "member: the other member's management addresses, comma separated")
	giveKey := flag.Bool("established", false, "member: this is the gateway on which the cluster was made")
	nets := flag.String("from", "", "enrol: the management subnets from which a new member can connect, comma separated")
	every := flag.Duration("every", 15*time.Second, "member: the time between two visits to the other member")
	showVersion := flag.Bool("version", false, "print the version and exit")
	complete.Flags(flag.CommandLine) // the shell's completion (D337)
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	log.SetFlags(0)
	log.SetOutput(plain.Log(os.Stderr)) // an entry is one line (D363)
	lx := platform.NewLinux()
	if lx.IsRoot() {
		log.Fatal("vgw-cluster must not run as root; vgwd starts it")
	}
	// It connects to the other member's cluster port and to nothing else
	// over TCP, and changes nothing on disk (D297).
	sandbox, err := lx.Confine(platform.Sandbox{Read: platform.SystemRead, TCP: platform.TCPConnectOnly, Connect: []uint16{cluster.Port}})
	if err != nil {
		log.Fatalf("confine: %v", err)
	}
	log.Printf("confined: %s", sandbox)
	r := root{socket: lx.ClusterSocket()}

	// Handed over by vgwd: the listening port, the gateway certificate,
	// its key, the cluster CA's certificate.
	own, leaf, ca, err := material(os.NewFile(4, "gateway certificate"), os.NewFile(5, "gateway key"), os.NewFile(6, "CA certificate"))
	if err != nil {
		log.Fatalf("gateway certificate: %v", err)
	}
	switch *mode {
	case "join":
		addr, err := netip.ParseAddr(*join)
		if err != nil {
			log.Fatalf("join: %q is not an address", *join)
		}
		err = cluster.Join(addr, *code, r)
		detail := ""
		if err != nil {
			detail = err.Error()
			log.Printf("the join did not succeed: %v", err)
		} else {
			log.Print("joined; vgwd restarts this process as a member")
		}
		// vgwd changes the mode either way and replaces this process. Until
		// it does there is nothing to do; ending here would only have the
		// join tried a second time.
		_ = r.ask(cluster.AskJoined, detail, nil)
		for {
			time.Sleep(time.Hour)
		}
	case "enrol":
		ln, err := net.FileListener(os.NewFile(3, "cluster port"))
		if err != nil {
			log.Fatalf("listening port: %v", err)
		}
		var from []netip.Prefix
		for _, s := range strings.Split(*nets, ",") {
			if p, err := netip.ParsePrefix(s); err == nil {
				from = append(from, p.Masked())
			}
		}
		log.Printf("version %s awaiting a new member", version)
		cfg := cluster.EnrolConfig(own)
		var gate cluster.Gate
		for {
			raw, err := ln.Accept()
			if err != nil {
				log.Fatalf("accept: %v", err)
			}
			// One at a time from each address; each attempt is counted.
			go func() {
				defer raw.Close()
				if !within(raw.RemoteAddr(), from) {
					log.Printf("refused %s: not in the management network", raw.RemoteAddr())
					return
				}
				leave, ok := gate.Enter(cluster.Host(raw.RemoteAddr()))
				if !ok {
					return
				}
				defer leave()
				if err := cluster.ServeEnrol(tls.Server(raw, cfg), leaf, r); err != nil {
					log.Printf("join from %s refused: %v", raw.RemoteAddr(), err)
					return
				}
				log.Printf("%s joined; vgwd restarts this process as a member", raw.RemoteAddr())
			}()
		}
	case "member":
		ln, err := net.FileListener(os.NewFile(3, "cluster port"))
		if err != nil {
			log.Fatalf("listening port: %v", err)
		}
		log.Printf("version %s, member of a cluster with %s", version, *peerUUID)
		cfg := cluster.ServerConfig(own, ca, *peerUUID)
		go func() {
			for {
				raw, err := ln.Accept()
				if err != nil {
					log.Fatalf("accept: %v", err)
				}
				go func() {
					defer raw.Close()
					if err := cluster.Serve(tls.Server(raw, cfg), r); err != nil {
						log.Printf("%s: %v", raw.RemoteAddr(), err)
					}
				}()
			}
		}()
		addrs := strings.Split(*peerAddrs, ",")
		// An admin runs a troubleshooting tool on the other member (D264):
		// asked after a few times a second, each run by itself, so that a
		// capture of a minute holds nothing else up.
		var addrMu sync.Mutex
		peerAddrsNow := func() []string {
			addrMu.Lock()
			defer addrMu.Unlock()
			return append([]string(nil), addrs...)
		}
		go func() {
			for {
				time.Sleep(300 * time.Millisecond)
				var job cluster.DiagJob
				if err := r.ask(cluster.AskDiagWanted, nil, &job); err != nil || job.ID == 0 {
					continue
				}
				go func() {
					ans := cluster.DiagAnswer{ID: job.ID, OK: true}
					var err error
					if ans.Data, err = cluster.AskDiag(peerAddrsNow(), own, ca, *peerUUID, r, job.Request); err != nil {
						ans = cluster.DiagAnswer{ID: job.ID, Detail: err.Error()}
					}
					_ = r.askFor(cluster.AskDiagAnswer, ans, nil, time.Minute)
				}()
			}
		}()
		// A code of a second factor used here is told to the other member at
		// once (D363), whatever else is going on between the two.
		go func() {
			for {
				time.Sleep(300 * time.Millisecond)
				var used []cluster.UsedCode
				if err := r.ask(cluster.AskUsedCodesWanted, nil, &used); err != nil || len(used) == 0 {
					continue
				}
				err := cluster.SendUsedCodes(peerAddrsNow(), own, ca, *peerUUID, r, used)
				if err != nil {
					log.Printf("the other member was not told of a code that was used here, and is told again: %v", err)
				}
				_ = r.ask(cluster.AskUsedCodesSent, cluster.UsedCodesSent{OK: err == nil, Used: used}, nil)
			}
		}()
		// Right after a join the other member is still changing over from
		// awaiting a member to being one; a visit now would only be refused.
		time.Sleep(4 * time.Second)
		for {
			info, sync, err := cluster.Call(addrs, own, ca, *peerUUID, *giveKey, r)
			detail := ""
			if err != nil {
				detail = err.Error()
			}
			if len(info.Me.Addresses) > 0 {
				addrMu.Lock()
				addrs = info.Me.Addresses // it may have told of a change
				addrMu.Unlock()
			}
			_ = r.Seen(err == nil, info, detail, sync)
			// The pictures of the login page that the configuration names
			// and this member does not have yet (D241).
			if err == nil {
				if n, aerr := cluster.FetchAssets(addrs, own, ca, *peerUUID, r); n > 0 {
					log.Printf("%d picture(s) of the login page taken from the other member", n)
				} else if aerr != nil {
					log.Printf("pictures of the login page: %v", aerr)
				}
			}
			// Until the next round, or sooner when a commit waits to be sent.
			for end := time.Now().Add(*every); time.Now().Before(end); {
				time.Sleep(time.Second)
				// An admin looks at the other member's status: it is asked
				// for now and handed over, and kept nowhere here.
				if r.statusWanted() {
					ps := cluster.PeerStatus{OK: true}
					if ps.Data, err = cluster.AskStatus(addrs, own, ca, *peerUUID, r); err != nil {
						ps = cluster.PeerStatus{Detail: err.Error()}
					}
					_ = r.ask(cluster.AskPeerStatus, ps, nil)
				}
				if r.due() {
					break
				}
			}
		}
	default:
		log.Fatalf("unknown mode %q", *mode)
	}
}

// material reads what was handed over as open files.
func material(certF, keyF, caF *os.File) (tls.Certificate, *x509.Certificate, *x509.Certificate, error) {
	var texts [3][]byte
	for i, f := range []*os.File{certF, keyF, caF} {
		b, err := io.ReadAll(io.LimitReader(f, 1<<20))
		f.Close()
		if err != nil {
			return tls.Certificate{}, nil, nil, err
		}
		texts[i] = b
	}
	pair, err := tls.X509KeyPair(texts[0], texts[1])
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	blk, _ := pem.Decode(texts[2])
	if blk == nil {
		return tls.Certificate{}, nil, nil, errors.New("the CA certificate is not PEM")
	}
	ca, err := x509.ParseCertificate(blk.Bytes)
	return pair, leaf, ca, err
}

func within(a net.Addr, nets []netip.Prefix) bool {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return false
	}
	for _, p := range nets {
		if p.Contains(ap.Addr().Unmap()) {
			return true
		}
	}
	return false
}
