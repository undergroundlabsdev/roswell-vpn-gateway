// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/complete"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// The shell's completion (D337): "vgw __complete <word>..." prints what
// may stand in place of the last word. The commands, their arguments and
// options come from the usage text, which is what "vgw --help" shows;
// the names of what the gateway has come from vgwd, when it answers the
// user who presses Tab (root) within completeWait.

// completeWait bounds all that one completion asks vgwd and the API
// server: past it, the names are left out.
var completeWait = time.Second

// The kinds of names that come from the running gateway.
const (
	kVPN      complete.Kind = "vpn"          // a VPN Connection
	kVR       complete.Kind = "vr"           // a Virtual Router with BGP
	kNeighbor complete.Kind = "bgp-neighbor" // a BGP neighbor of the Virtual Router before it
	kInstance complete.Kind = "instance"     // Management, a Virtual Router or an Outside interface
	kTable    complete.Kind = "table"        // a Virtual Router or an Outside interface
	kOutside  complete.Kind = "outside"      // an Outside interface
	kLabel    complete.Kind = "label"        // a label of an Ethernet interface
	kIface    complete.Kind = "interface"    // any interface's label: a port, a tunnel, a loopback
	kDevice   complete.Kind = "device"       // an Ethernet interface or a VLAN
	kRevision complete.Kind = "revision"     // a kept configuration
	kCA       complete.Kind = "pki-ca"
	kCert     complete.Kind = "pki-cert"
	kPeer     complete.Kind = "pki-peer"
	kTrusted  complete.Kind = "pki-trusted"
	kSerial   complete.Kind = "pki-serial" // of a certificate the CA before it issued
	kAccount  complete.Kind = "account"    // an admin account
)

// placeholderKinds says what each placeholder of the usage text is. A
// placeholder that is not here fails the tests: a new one needs a word.
var placeholderKinds = map[string]complete.Kind{
	"file": complete.Files, "cert.pem": complete.Files, "key.pem": complete.Files, "ca.pem": complete.Files,
	"request.pem": complete.Files, "crl file": complete.Files, "FILE": complete.Files,
	"label": kLabel, "device": kDevice, "number": complete.Free, "address": complete.Free,
	"id": kRevision, "common name": complete.Free, "cn": complete.Free, "a,b,...": complete.Free,
	"ca": kCA, "serial": kSerial, "trusted ca": kTrusted, "fingerprint": complete.Free, "uuid": complete.Free, "role": complete.Free,
	"VR-nn": kVR, "neighbor": kNeighbor, "VR-nn|OUT-nnnn": kTable,
	"NAME": kInstance, "ADDRESS": complete.Free, "ADDRESS|NAME": complete.Free, "N": complete.Free,
	"key": complete.Free, "TEXT": complete.Free, "VPN": kVPN, "OUT-nnnn": kOutside, "LABEL": kIface,
}

// nameKinds: what <name> is depends on the command; elsewhere it is a
// new name.
var nameKinds = map[string]complete.Kind{
	"pki cert show": kCert, "pki cert delete": kCert, "pki peer delete": kPeer,
	"pki ca delete": kCA, "pki trust delete": kTrusted, "web certificate set": kCert,
	"admin password": kAccount, "admin reset-mfa": kAccount, "admin delete": kAccount, "admin role": kAccount,
	"admin key list": kAccount, "admin key add": kAccount, "admin key delete": kAccount,
}

func kindOf(path []string, ph string) (complete.Kind, bool) {
	if ph == "name" {
		return nameKinds[strings.Join(path, " ")], true
	}
	k, ok := placeholderKinds[ph]
	return k, ok
}

// commandTree is vgw's commands as the usage text has them. The
// troubleshooting tools each take --other as well, which their part of
// the text says in words.
func commandTree() (*complete.Node, error) {
	// The tools and the logs are two parts of the text (D392).
	rest := strings.Replace(strings.Replace(usage, diagUsage, "", 1), logUsage, "", 1)
	root, err := complete.ParseUsage(rest, "vgw ", kindOf)
	diag, err2 := complete.ParseUsage(diagUsage+logUsage, "vgw ", kindOf)
	diag.AddOption(complete.Option{Name: "--other"})
	root.Merge(diag)
	return root, errors.Join(err, err2)
}

func completeCmd(words []string, out io.Writer) int {
	tree, _ := commandTree()
	complete.Print(out, tree.Complete(words, gatewayNames(time.Now().Add(completeWait))))
	return 0
}

// gatewayNames asks vgwd, and for the accounts the API server, for the
// names of one kind, each question once, until the deadline. Whatever
// fails (no vgwd, not root, no answer in time) gives no names, quietly.
func gatewayNames(deadline time.Time) complete.Names {
	answers := map[string]*control.Response{}
	ask := func(req control.Request) *control.Response {
		key := req.Op + " " + req.Which + " " + req.Sub
		if r, ok := answers[key]; ok {
			return r
		}
		answers[key] = nil
		left := time.Until(deadline)
		if left <= 0 {
			return nil
		}
		r, err := control.Call(controlSocket(), req, left)
		if err != nil || r.Error != "" {
			return nil
		}
		answers[key] = r
		return r
	}
	var running *config.Config
	runningAsked := false
	cfg := func() *config.Config {
		if !runningAsked {
			runningAsked = true
			if r := ask(control.Request{Op: control.OpShow, Which: "running"}); r != nil {
				running, _ = config.ParseFor([]byte(r.Text), r.Gateway, r.GatewayName)
			}
		}
		return running
	}
	outsides := func(c *config.Config) (out []string) {
		for _, in := range c.Interfaces {
			if _, ok := config.OutsideNumber(in.Label); ok {
				out = append(out, in.Label)
			}
		}
		return out
	}
	vrs := func(c *config.Config, bgp bool) (out []string) {
		for _, v := range c.VirtualRouters {
			if !bgp || v.BGP != nil {
				out = append(out, v.Name)
			}
		}
		return out
	}
	pki := func(kind string) (out []string) {
		if r := ask(control.Request{Op: control.OpPKI, Sub: control.PKIList}); r != nil {
			for _, p := range r.PKI {
				if p.Kind == kind {
					out = append(out, p.Name)
				}
			}
		}
		return out
	}
	ports := func() []control.Port {
		if r := ask(control.Request{Op: control.OpPorts}); r != nil {
			return r.Ports
		}
		return nil
	}
	last := func(words []string) string {
		if len(words) == 0 {
			return ""
		}
		return words[len(words)-1]
	}
	return func(k complete.Kind, words []string) (out []string) {
		switch k {
		case kVPN, kVR, kNeighbor, kInstance, kTable, kOutside:
			c := cfg()
			if c == nil {
				return nil
			}
			switch k {
			case kVPN:
				for _, v := range c.VPNConnections {
					out = append(out, v.Name)
				}
			case kVR:
				out = vrs(c, true)
			case kNeighbor:
				if v := c.VR(last(words)); v != nil && v.BGP != nil {
					for _, n := range v.BGP.Neighbors {
						out = append(out, n.Address)
					}
				}
			case kInstance:
				out = append(append([]string{control.DiagManagement}, vrs(c, false)...), outsides(c)...)
			case kTable:
				out = append(vrs(c, false), outsides(c)...)
			case kOutside:
				out = outsides(c)
			}
		case kLabel, kDevice:
			for _, p := range ports() {
				if k == kDevice {
					out = append(out, p.Device)
				} else if p.Label != "" {
					out = append(out, p.Label)
				}
			}
			if k == kLabel {
				if c := cfg(); c != nil {
					for _, in := range c.Interfaces {
						out = append(out, in.Label)
					}
				}
			}
		case kIface:
			for _, p := range ports() {
				if p.Label != "" {
					out = append(out, p.Label)
				}
			}
			if c := cfg(); c != nil {
				for _, t := range c.TunnelInterfaces {
					out = append(out, t.Label())
				}
				for _, l := range c.Loopbacks {
					out = append(out, l.Label())
				}
			}
		case kRevision:
			if r := ask(control.Request{Op: control.OpShow, Which: "revisions"}); r != nil {
				for _, h := range r.History {
					out = append(out, h.ID)
				}
			}
		case kCA:
			out = pki(control.PKIKindCA)
		case kCert:
			out = pki(control.PKIKindCert)
		case kPeer:
			out = pki(control.PKIKindPeer)
		case kTrusted:
			out = pki(control.PKIKindTrusted)
		case kSerial:
			if r := ask(control.Request{Op: control.OpPKI, Sub: control.PKIList}); r != nil {
				for _, p := range r.PKI {
					if p.Kind == control.PKIKindCA && p.Name == last(words) {
						for _, c := range p.Certs {
							out = append(out, c.Serial)
						}
					}
				}
			}
		case kAccount:
			left := time.Until(deadline)
			if left <= 0 {
				return nil
			}
			m, status, err := localCall(map[string]string{"op": "list"}, left)
			if err != nil || status != http.StatusOK {
				return nil
			}
			list, _ := m["accounts"].([]any)
			for _, x := range list {
				a, _ := x.(map[string]any)
				if n, _ := a["name"].(string); n != "" {
					out = append(out, n)
				}
			}
		}
		sort.Strings(out)
		return out
	}
}
