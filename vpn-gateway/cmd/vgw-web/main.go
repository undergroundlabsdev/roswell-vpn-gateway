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
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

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
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := a.c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
	}
	return resp.StatusCode, nil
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
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	log.SetFlags(0)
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
	// 5 its private key.
	ln, err := net.FileListener(os.NewFile(3, "listening socket"))
	if err != nil {
		log.Fatalf("listening socket: %v", err)
	}
	cert, err := tls.X509KeyPair(readAll(4, "certificate"), readAll(5, "private key"))
	if err != nil {
		log.Fatalf("certificate: %v", err)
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
			Certificates: []tls.Certificate{cert},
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
