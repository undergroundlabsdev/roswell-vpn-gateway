// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Command vgw-watchdog is the gateway's watchdog (D315): a service of its own
// that systemd starts. It runs the minor daemons vgwd wants (the SNMP and
// LLDP daemons) as its children, and watches the critical services:
// vgwd, the IKE daemons, the routing daemon and the daemon of the cluster
// addresses. See package watch.
package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"roswell-vpn-gateway/internal/complete"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/supervise"
	"roswell-vpn-gateway/internal/watch"
)

// How often it does each thing.
const (
	wantEvery  = 3 * time.Second  // reads what vgwd wants
	checkEvery = watch.CheckEvery // checks the critical services
	scanEvery  = watch.ScanEvery  // looks at dpkg, and for replaced files in use (D340)
)

func main() {
	complete.Nothing() // it takes no arguments: the shell offers none (D337)
	log.SetFlags(0)
	if len(os.Args) > 1 {
		fmt.Fprintln(os.Stderr, "usage: vgw-watchdog (its service, roswell-watchdog.service, starts it)")
		os.Exit(2)
	}
	if os.Geteuid() != 0 {
		log.Fatal("vgw-watchdog runs as root")
	}
	sup := supervise.New(log.Printf)
	w := &watch.Watcher{
		Root: "/",
		Sys:  watch.Linux{Root: "/", Socket: platform.LinuxPaths.Socket},
		Run:  sup,
		Log:  log.Printf,
		Self: os.Getpid(),
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)

	read := func() watch.Want {
		want, err := watch.ReadWant("/")
		if err != nil {
			log.Printf("what vgwd wants cannot be read: %v", err)
		}
		return want
	}
	want := read()
	w.Daemons(want)
	w.Check(want)
	watch.Notify("READY=1")
	wantT := time.NewTicker(wantEvery)
	checkT := time.NewTicker(checkEvery)
	scanT := time.NewTicker(scanEvery)
	for {
		select {
		case <-stop:
			// Its children end with it; systemd ends what is left of them.
			sup.StopAll()
			return
		case <-wantT.C:
			want = read()
			w.Daemons(want)
		case <-checkT.C:
			w.Check(want)
			// Told only while the loop goes round: a watch that hangs is
			// restarted by systemd (WatchdogSec).
			watch.Notify("WATCHDOG=1")
		case <-scanT.C:
			w.Scan(want)
		}
	}
}
