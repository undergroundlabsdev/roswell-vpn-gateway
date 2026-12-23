// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Command vgw-auth is the PAM module's helper (D321): pam_roswell.so runs
// it as root for sshd and sudo, hands it the fields of one question on
// standard input, each ended by a NUL byte (step, service, name, password,
// from, ticket, code, key), and reads one line back: "ok <role>", "code
// <ticket>", "no <why>", or "skip" for a name or a machine that is not the
// gateway's to decide, or "down" when it could not ask. The step "password"
// is sudo's; "account" and "session" are sshd's, after it verified a key
// (D362), which key says in the second. It asks the gateway's API server,
// which alone knows the accounts.
//
// sshd with the settings of a release before 1.12 asks the password too, and
// then, with the ticket, the code (D364): between the unpacking of an
// upgrade and its end, and while a step of it that failed has left those
// settings in force. So the fields are those of 1.11 with the key at their
// end, which that release's module does not send, and the API server of
// either release understands the question.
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

	"roswell-vpn-gateway/internal/complete"
	"roswell-vpn-gateway/internal/platform"
)

var fieldNames = []string{"step", "service", "name", "password", "from", "ticket", "code", "key"}

// parse reads the fields; anything but exactly those is refused.
func parse(b []byte) (map[string]string, error) {
	parts := strings.Split(string(b), "\x00")
	n := len(parts) - 1
	if n != len(fieldNames) && n != len(fieldNames)-1 || parts[n] != "" {
		return nil, errors.New("the input does not have the correct fields of a login")
	}
	out := map[string]string{}
	for i, p := range parts[:n] {
		out[fieldNames[i]] = p
	}
	return out, nil
}

// question is what the API server is asked: without the fields that are
// empty, as that of 1.11 refuses one it does not know.
func question(in map[string]string) []byte {
	out := map[string]string{}
	for k, v := range in {
		if v != "" {
			out[k] = v
		}
	}
	b, _ := json.Marshal(out)
	return b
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
	return "down\n"
}

// asksPassword: a step of sudo, or of sshd with the settings of before 1.12.
func asksPassword(step string) bool { return step == "password" || step == "code" }

// groupOf is the group whose members a question is about. A password: the
// accounts vgwd made (D322); any other user of the machine has the
// system's own password, the setup wizard's admin too, whose name is also
// the gateway's account admin. sshd: every account whose keys are the
// gateway's (D362), that admin included.
func groupOf(step string) string {
	if asksPassword(step) {
		return platform.LoginGroup
	}
	return platform.KeyGroup
}

// member: whether the Linux account is in the group.
func member(name, group string) bool {
	u, err := user.Lookup(name)
	if err != nil {
		return false
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return false
	}
	ids, err := u.GroupIds()
	return err == nil && slices.Contains(ids, g.Gid)
}

// wait is how long the API server has: a password may have to be checked
// at a server outside the gateway. A login by key goes on without an answer
// (the module lets it, "down"): sshd took the key from a file that only
// vgwd writes.
func wait(step string) time.Duration {
	if asksPassword(step) {
		return 30 * time.Second
	}
	return 10 * time.Second
}

func main() {
	// It takes no arguments (pam_roswell.so writes to it): the shell
	// offers none (D337).
	complete.Nothing()
	if os.Geteuid() != 0 {
		fmt.Println("no vgw-auth must run as root")
		os.Exit(1)
	}
	b, _ := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	in, err := parse(b)
	if err != nil {
		fmt.Println("no " + err.Error())
		os.Exit(1)
	}
	if !member(in["name"], groupOf(in["step"])) {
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
	client := &http.Client{Timeout: wait(in["step"]), Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	var a answer
	if resp, err := client.Post("http://api/local/v1/ssh", "application/json", bytes.NewReader(question(in))); err == nil {
		// Anything but an answer ("error") is "down".
		_ = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&a)
		resp.Body.Close()
	}
	fmt.Print(a.line())
}
