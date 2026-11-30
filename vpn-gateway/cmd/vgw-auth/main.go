// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Command vgw-auth is the PAM module's helper (D321): pam_roswell.so runs
// it as root for sshd and sudo, hands it the fields of one step of a login
// on standard input, each ended by a NUL byte (step, service, name,
// password, from, ticket, code), and reads one line back: "ok <role>",
// "code <ticket>", "no <why>", or "skip" for a name or a machine that is
// not the gateway's to decide. It asks the gateway's API server, which
// alone checks a login.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"slices"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/platform"
)

var fieldNames = []string{"step", "service", "name", "password", "from", "ticket", "code"}

// parse reads the fields; anything but exactly those is refused.
func parse(b []byte) (map[string]string, error) {
	parts := strings.Split(string(b), "\x00")
	if len(parts) != len(fieldNames)+1 || parts[len(parts)-1] != "" {
		return nil, errors.New("not the fields of a login")
	}
	out := map[string]string{}
	for i, n := range fieldNames {
		out[n] = parts[i]
	}
	return out, nil
}

type answer struct {
	Result  string `json:"result"`
	Role    string `json:"role"`
	Ticket  string `json:"ticket"`
	Message string `json:"message"`
}

// line is the answer for the PAM module, on one line.
func (a answer) line() string {
	one := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	switch a.Result {
	case "ok":
		return "ok " + one(a.Role) + "\n"
	case "code":
		return "code " + one(a.Ticket) + "\n"
	case "no":
		return "no " + one(a.Message) + "\n"
	case "skip":
		return "skip\n"
	}
	return "no the gateway's API server did not answer\n"
}

// skip: a password step for a Linux account vgwd did not make for SSH is
// not the gateway's to decide (D322): the system's own passwords do, as
// for any user of the machine. That keeps the wizard's operating system
// user admin, whose name is also the gateway's account admin, on its own
// password over SSH and with sudo.
func skip(in map[string]string, member func(name string) bool) bool {
	return in["step"] == "password" && !member(in["name"])
}

// member: whether the Linux account is in the group of the accounts vgwd
// makes for SSH.
func member(name string) bool {
	u, err := user.Lookup(name)
	if err != nil {
		return false
	}
	g, err := user.LookupGroup(platform.LoginGroup)
	if err != nil {
		return false
	}
	ids, err := u.GroupIds()
	return err == nil && slices.Contains(ids, g.Gid)
}

func main() {
	if os.Geteuid() != 0 {
		fmt.Println("no vgw-auth runs as root")
		os.Exit(1)
	}
	b, _ := io.ReadAll(io.LimitReader(os.Stdin, 8192))
	in, err := parse(b)
	if err != nil {
		fmt.Println("no " + err.Error())
		os.Exit(1)
	}
	if skip(in, member) {
		fmt.Println("skip")
		return
	}
	sock := platform.NewLinux().APISocket()
	// No API server on this machine (not converted yet): not the
	// gateway's to say; the system's own passwords decide.
	if _, err := os.Stat(sock); err != nil {
		fmt.Println("skip")
		return
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	body, _ := json.Marshal(in)
	var a answer
	if resp, err := client.Post("http://api/local/v1/ssh", "application/json", bytes.NewReader(body)); err == nil {
		_ = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&a)
		resp.Body.Close()
	}
	fmt.Print(a.line())
}
