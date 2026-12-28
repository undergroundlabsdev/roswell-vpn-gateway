// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/backup"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localzone"
	"roswell-vpn-gateway/internal/platform"
)

// Scheduled backups (D320): an encrypted gateway bundle of this gateway,
// uploaded by SFTP. The bundle is sealed under vgwd's lock, which is then
// let go: the upload may take minutes.

// backupMu lets one backup run at a time.
var backupMu sync.Mutex

// errBackupBusy: one is being made already.
var errBackupBusy = errors.New("the gateway already makes a backup now")

// hostKeyOf gives a key line with its fingerprint, as OpenSSH prints it.
func hostKeyOf(line string) control.BackupHostKey {
	k := control.BackupHostKey{Line: line}
	if f := strings.Fields(line); len(f) >= 2 {
		if blob, err := base64.StdEncoding.DecodeString(f[1]); err == nil {
			sum := sha256.Sum256(blob)
			k.Fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		}
	}
	return k
}

func backupInfo(pub string, last backup.Last) *control.BackupInfo {
	return &control.BackupInfo{PublicKey: pub, Attempt: last.Attempt, Success: last.Success, File: last.File, Error: last.Error}
}

func (d *daemon) backupDir() string { return filepath.Join(d.lx.StateDir, backup.Dir) }

// backupStatus is this gateway's key and what its last backups did.
func (d *daemon) backupStatus() *control.BackupInfo {
	host, _ := os.Hostname()
	pub, err := d.lx.BackupKey(d.ctx, d.backupDir(), host)
	if err != nil {
		log.Printf("backups: %v", err)
	}
	return backupInfo(pub, backup.Load(d.lx.StateDir))
}

func (d *daemon) backupSSH(b *config.Backups) platform.BackupSSH {
	return platform.BackupSSH{Server: b.Server, Port: b.PortOf(), User: b.User, HostKey: b.HostKey, Dir: d.backupDir()}
}

// opBackup answers OpBackup, before vgwd's lock: a scan, a test and a
// backup may each take a while.
func (d *daemon) opBackup(req control.Request) control.Response {
	switch req.Sub {
	case "status":
		return control.Response{OK: true, Backup: d.backupStatus()}
	case "scan":
		keys, err := d.lx.BackupScan(d.ctx, req.Name, req.Port)
		if err != nil {
			return fail("%v", err)
		}
		info := &control.BackupInfo{}
		for _, k := range keys {
			info.HostKeys = append(info.HostKeys, hostKeyOf(k))
		}
		return control.Response{OK: true, Backup: info}
	case "test":
		d.mu.Lock()
		c, err := d.store.Candidate()
		d.mu.Unlock()
		if err != nil {
			return fail("%v", err)
		}
		b := c.Backups
		if b == nil || b.Server == "" || b.HostKey == "" {
			return fail("first, set up the server and pin its key")
		}
		// The candidate is kept with its problems; a test takes none.
		check := config.New()
		check.Backups = b
		for _, p := range check.Validate() {
			if p.Where == "Backups" {
				return fail("%s", p.Text)
			}
		}
		if !backupMu.TryLock() {
			return fail("the gateway makes a backup now. Test again in a moment")
		}
		defer backupMu.Unlock()
		host, _ := os.Hostname()
		if _, err := d.lx.BackupKey(d.ctx, d.backupDir(), host); err != nil {
			return fail("%v", err)
		}
		err = d.lx.BackupTest(d.ctx, d.backupSSH(b), b.Directory)
		log.Print(auditLine(req, "backup test: "+auditOutcome(errResp(err))))
		if err != nil {
			return fail("the server answered: %v", err)
		}
		return control.Response{OK: true, Text: "The gateway logged in and read the directory."}
	case "run":
		err := d.backupRun(committer(req))
		log.Print(auditLine(req, "backup: "+auditOutcome(errResp(err))))
		if err != nil {
			return fail("%v", err)
		}
		return control.Response{OK: true, Backup: d.backupStatus()}
	}
	return fail("unknown backup operation %q", req.Sub)
}

func errResp(err error) control.Response {
	if err != nil {
		return control.Response{Error: err.Error()}
	}
	return control.Response{OK: true}
}

// backupRun makes a backup now, with the running configuration's settings.
func (d *daemon) backupRun(by string) error {
	if !backupMu.TryLock() {
		return errBackupBusy
	}
	defer backupMu.Unlock()
	d.mu.Lock()
	run, err := d.store.Running()
	if err != nil {
		d.mu.Unlock()
		return err
	}
	b := run.Backups
	if b == nil || b.Server == "" || b.HostKey == "" || b.Passphrase == "" {
		d.mu.Unlock()
		return errors.New("the backups are not set up in the running configuration")
	}
	sealed, _, bad := d.bundleSeal(b.Passphrase)
	d.mu.Unlock()
	now := time.Now()
	last := backup.Load(d.lx.StateDir)
	last.Attempt = now
	if bad != nil {
		last.Error = bad.Error
		_ = backup.Save(d.lx.StateDir, last)
		return errors.New(bad.Error)
	}
	host, _ := os.Hostname()
	name := backup.Name(host, now)
	tmp := filepath.Join(d.lx.SysRoot, "run/roswell", "backup.bundle")
	err = os.WriteFile(tmp, sealed, 0o600)
	if err == nil {
		_, err = d.lx.BackupKey(d.ctx, d.backupDir(), host)
	}
	if err == nil {
		err = d.lx.BackupPut(d.ctx, d.backupSSH(b), tmp, b.Directory, name)
	}
	_ = os.Remove(tmp)
	if err != nil {
		last.Error = err.Error()
		_ = backup.Save(d.lx.StateDir, last)
		return fmt.Errorf("the backup could not be uploaded: %v", err)
	}
	last.Success, last.File, last.Error = now, name, ""
	if err := backup.Save(d.lx.StateDir, last); err != nil {
		log.Printf("backups: %v", err)
	}
	log.Printf("backup %s uploaded to %s (%d bytes), by %s", name, b.Server, len(sealed), by)
	return nil
}

// backupLoop makes the scheduled backups: it looks every minute whether
// one is due.
func (d *daemon) backupLoop() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-t.C:
		}
		d.mu.Lock()
		run, err := d.store.Running()
		d.mu.Unlock()
		if err != nil || !backup.Due(run.Backups, localzone.Now(), backup.Load(d.lx.StateDir)) {
			continue
		}
		req := control.Request{By: "the schedule"}
		err = d.backupRun(req.By)
		if errors.Is(err, errBackupBusy) {
			continue // one an admin asked for is being made
		}
		log.Print(auditLine(req, "backup: "+auditOutcome(errResp(err))))
	}
}
