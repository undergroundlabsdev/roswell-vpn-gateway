// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// vgw-api is the API server (SPEC §9). vgwd starts it as its own
// unprivileged user and hands it its listening socket; it never has root.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/api"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/platform"
)

var version = "dev"

func main() {
	webUID := flag.Uint("web-uid", 0, "the user the web server runs as")
	dir := flag.String("dir", "", "the directory of the account store")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	log.SetFlags(0)
	lx := platform.NewLinux()
	if lx.IsRoot() {
		log.Fatal("vgw-api must not run as root; vgwd starts it")
	}
	// It changes only its own directory, SQLite's temporary files
	// included, and listens on no TCP port; it connects to the
	// directories, RADIUS and TACACS+ servers wherever they are (D297).
	if err := os.Setenv("SQLITE_TMPDIR", *dir); err != nil {
		log.Fatalf("environment: %v", err)
	}
	sandbox, err := lx.Confine(platform.Sandbox{Read: platform.SystemRead, Write: []string{*dir}, TCP: platform.TCPNoBind})
	if err != nil {
		log.Fatalf("confine: %v", err)
	}
	log.Printf("confined: %s", sandbox)
	// The listening socket is handed over as descriptor 3.
	ln, err := net.FileListener(os.NewFile(3, "api socket"))
	if err != nil {
		log.Fatalf("listening socket: %v", err)
	}
	store, err := accounts.Open(filepath.Join(*dir, "accounts.db"))
	if err != nil {
		log.Fatalf("account store: %v", err)
	}
	defer store.Close()
	// A gateway that never had an account gets its first one (D253).
	if made, err := store.Seed(); err != nil {
		log.Fatalf("account store: %v", err)
	} else if made {
		log.Printf("the first account, %q, was made with the initial password; the first login must change it", accounts.InitialName)
	}

	srv := &api.Server{
		Accounts: store,
		Dir:      *dir,
		WebUID:   uint32(*webUID),
		Backend: func(r control.Request) (*control.Response, error) {
			return control.Call(lx.ControlSocket(), r, 4*time.Minute)
		},
	}
	hs := &http.Server{
		Handler:           srv.Handler(),
		ConnContext:       api.ConnContext(lx.PeerUID),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	go srv.AccountsLoop()
	go srv.RecheckLoop()
	log.Printf("version %s ready", version)
	log.Fatal(hs.Serve(ln))
}
