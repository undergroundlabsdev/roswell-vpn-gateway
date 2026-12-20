// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// vgw-web is the web server (SPEC §9). vgwd opens port 443 on the
// management interface and starts vgw-web as its own unprivileged user
// with that socket, and with its certificate and key, handed over as open
// files: it can open neither the port nor the key file itself.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"roswell-vpn-gateway/internal/complete"
	"roswell-vpn-gateway/internal/plain"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/web"
)

var version = "dev"

// apiClient talks to the API server over its Unix socket.
type apiClient struct{ c *http.Client }

func (a apiClient) Do(method, path, token string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://api"+path, rd)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	token, seen := web.SplitToken(token)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if seen > 0 {
		req.Header.Set("If-Match", strconv.Quote(strconv.Itoa(seen)))
	}
	resp, err := a.c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, readAnswer(resp, out)
}

// maxAnswer is the largest answer of the API server that is read: more than
// a gateway bundle (8 MB, a third more in JSON) and any list takes.
const maxAnswer = 16 << 20

// readAnswer reads the API server's answer. One that is not understood, or
// is cut off at maxAnswer, is an error: as an empty answer it would be shown
// as if there were nothing, no BGP neighbor and no route (D363). With a
// status that is no success the status is the answer.
func readAnswer(resp *http.Response, out any) error {
	if out == nil {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err == nil && len(b) > maxAnswer {
		err = errors.New("larger than expected")
	}
	if err == nil {
		err = json.Unmarshal(b, out)
	}
	if err != nil && resp.StatusCode == http.StatusOK {
		err = fmt.Errorf("the answer of the API server could not be read: %w", err)
		log.Printf("%s %s: %v", resp.Request.Method, resp.Request.URL.Path, err)
		return err
	}
	return nil
}

func readAll(fd uintptr, name string) []byte {
	f := os.NewFile(fd, name)
	if f == nil {
		log.Fatalf("%s was not handed over", name)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		log.Fatalf("%s: %v", name, err)
	}
	return b
}

func main() {
	showVersion := flag.Bool("version", false, "print the version and exit")
	withMLDSA := flag.Bool("mldsa", false, "an ML-DSA certificate and its key are handed over too, as files 6 and 7 (vgwd says so)")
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
		log.Fatal("vgw-web must not run as root; vgwd starts it")
	}
	// It serves what it was handed and asks vgw-api over a Unix socket:
	// nothing on disk to change, no program to run, no TCP of its own
	// (D297).
	sandbox, err := lx.Confine(platform.Sandbox{Read: platform.SystemRead, TCP: platform.TCPNone})
	if err != nil {
		log.Fatalf("confine: %v", err)
	}
	log.Printf("confined: %s", sandbox)
	// Handed over by vgwd: 3 the listening socket, 4 the certificate,
	// 5 its private key; with -mldsa, 6 and 7 an ML-DSA certificate and
	// its key (D346).
	ln, err := net.FileListener(os.NewFile(3, "listening socket"))
	if err != nil {
		log.Fatalf("listening socket: %v", err)
	}
	cert, err := tls.X509KeyPair(readAll(4, "certificate"), readAll(5, "private key"))
	if err != nil {
		log.Fatalf("certificate: %v", err)
	}
	var pq *tls.Certificate
	if *withMLDSA {
		c, err := tls.X509KeyPair(readAll(6, "ML-DSA certificate"), readAll(7, "ML-DSA private key"))
		if err != nil {
			// The classical certificate serves every browser.
			log.Printf("ML-DSA certificate not served: %v", err)
		} else {
			pq = &c
			log.Printf("an ML-DSA certificate is served to browsers that offer ML-DSA")
		}
	}

	sock := lx.APISocket()
	api := apiClient{c: &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
		MaxIdleConns: 4,
	}}}
	srv, err := web.New(api)
	if err != nil {
		log.Fatal(err)
	}
	srv.Release = version
	hs := &http.Server{
		Handler:     srv.Handler(),
		ConnContext: web.ConnContext,
		TLSConfig: &tls.Config{
			// The ML-DSA certificate to a browser that offers ML-DSA in
			// TLS 1.3, the classical one to every other (D346).
			GetCertificate: web.PickCertificate(&cert, pq),
			// TLS 1.2 and above; with 1.2 only suites that authenticate the
			// data they encrypt, and only the NIST curves (SPEC §9, §10.1).
			MinVersion: tls.VersionTLS12,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			},
			CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},
			NextProtos:       []string{"h2", "http/1.1"},
		},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // handshake noise from scanners is not logged
	}
	log.Printf("version %s ready", version)
	log.Fatal(hs.ServeTLS(ln, "", ""))
}
