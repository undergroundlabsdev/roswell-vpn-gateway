// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// The web interface's certificates (D346): this gateway's own, in its
// section of the candidate. "vgw web certificate" says what runs, what the
// candidate holds and the warnings; "vgw web certificate set" changes the
// candidate, which a commit applies.

const ownWeb = "own"

func webView(which string) (*config.Config, int) {
	resp, rc := call(control.Request{Op: control.OpShow, Which: which}, time.Minute)
	if resp == nil {
		return nil, rc
	}
	if resp.Error != "" {
		return nil, finish(resp, "")
	}
	c, err := config.ParseFor([]byte(resp.Text), resp.Gateway, resp.GatewayName)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw: cannot read the", which, "configuration:", err)
		return nil, 1
	}
	c.Base = resp.CandidateRevision
	return c, 0
}

func webWords(w *config.WebCertificates) (string, string) {
	classical, pq := "the gateway's own (made when the gateway was installed)", "none"
	if w != nil && w.Classical != "" {
		classical = w.Classical
	}
	if w != nil && w.MLDSA != "" {
		pq = w.MLDSA
	}
	return classical, pq
}

func webCertCmd(args []string) int {
	bad := func() int { fmt.Fprint(os.Stderr, mistake(append([]string{"web", "certificate"}, args...))); return 2 }
	switch {
	case len(args) == 0:
		run, rc := webView("running")
		if run == nil {
			return rc
		}
		cand, rc := webView("candidate")
		if cand == nil {
			return rc
		}
		classical, pq := webWords(run.Web)
		fmt.Printf("Classical certificate:      %s\n", classical)
		fmt.Printf("Post-quantum (ML-DSA):      %s\n", pq)
		if c, p := webWords(cand.Web); c != classical || p != pq {
			fmt.Printf("In the candidate, not committed: %s, ML-DSA: %s\n", c, p)
		}
		fmt.Println("Browsers that offer ML-DSA get the ML-DSA certificate. All other browsers get the classical certificate.")
		fmt.Println("Browsers that offer ML-DSA get it also if they do not trust its CA. OpenSSL 3.5 (and thus curl) offers")
		fmt.Println("ML-DSA by default. Chrome 150 and later can also offer it. Before you select an ML-DSA certificate,")
		fmt.Println("install the ML-DSA CA on the machines of the admins. If you do not, they get a certificate error.")
		if resp, _ := call(control.Request{Op: control.OpPKI, Sub: control.PKIList}, time.Minute); resp != nil {
			for _, it := range resp.PKI {
				if it.Kind == control.PKIKindCert && it.WebWarning != "" && (run.Web != nil && (it.Name == run.Web.Classical || it.Name == run.Web.MLDSA) ||
					cand.Web != nil && (it.Name == cand.Web.Classical || it.Name == cand.Web.MLDSA)) {
					fmt.Printf("Warning: certificate %s: %s.\n", it.Name, it.WebWarning)
				}
			}
		}
		return 0
	case args[0] == "set" && len(args) > 1:
		cand, rc := webView("candidate")
		if cand == nil {
			return rc
		}
		w := config.WebCertificates{}
		if cand.Web != nil {
			w = *cand.Web
		}
		rest := args[1:]
		for len(rest) > 0 {
			if len(rest) < 2 || strings.HasPrefix(rest[1], "--") {
				return bad()
			}
			switch rest[0] {
			case "--classical":
				w.Classical = rest[1]
				if w.Classical == ownWeb {
					w.Classical = ""
				}
			case "--mldsa":
				w.MLDSA = rest[1]
				if w.MLDSA == "none" {
					w.MLDSA = ""
				}
			default:
				return bad()
			}
			rest = rest[2:]
		}
		cand.Web = &w
		if w.Empty() {
			cand.Web = nil
		}
		text, err := cand.Marshal()
		if err != nil {
			fmt.Fprintln(os.Stderr, "vgw:", err)
			return 1
		}
		resp, rc := call(control.Request{Op: control.OpLoad, Text: string(text), Base: cand.Base}, time.Minute)
		if resp == nil {
			return rc
		}
		if resp.Error == "" && len(resp.Problems) > 0 {
			fmt.Fprintln(os.Stderr, "The change is saved in the candidate. The candidate has problems, so you cannot commit it yet:")
		}
		done := "The change is saved in the candidate. To commit it, use \"vgw commit\". The web server then restarts with the new certificates."
		if w.MLDSA != "" {
			// Chosen by what a browser supports, not by what it trusts (D346).
			done += "\nBrowsers that offer ML-DSA get " + w.MLDSA + " also if they do not trust its CA. Before you commit, install that CA on the machines of the admins. If you do not, they get a certificate error."
		}
		return finish(resp, done)
	}
	return bad()
}
