// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"roswell-vpn-gateway/internal/sshkey"
)

// "vgw admin key ..." (D362): the SSH keys of the superusers.

// sshAccount is an account as the API server lists it, the part about SSH.
type sshAccount struct {
	Name       string `json:"name"`
	Role       string `json:"role"`
	NoPassword bool   `json:"no_password"`
	SSH        bool   `json:"ssh"`
	Keys       []struct {
		Name        string    `json:"name"`
		Kind        string    `json:"kind"`
		Fingerprint string    `json:"fingerprint"`
		Added       time.Time `json:"added"`
	} `json:"ssh_keys"`
}

// sshAccounts are the accounts, and whether what they allow is in force.
func sshAccounts(m map[string]any) (list []sshAccount, ready bool) {
	var out struct {
		Accounts []sshAccount `json:"accounts"`
		Ready    bool         `json:"ssh_ready"`
	}
	b, _ := json.Marshal(m)
	_ = json.Unmarshal(b, &out)
	return out.Accounts, out.Ready
}

// sshProblem says why sshd takes none of the gateway's keys, when the API
// server says that it does not (D366).
func sshProblem(m map[string]any) string {
	why, _ := m["ssh_problem"].(string)
	if why == "" {
		return ""
	}
	return "Nobody can log in over SSH with a key of the gateway's accounts now: " + why + "\n"
}

// keyText is the key of "vgw admin key add": typed or pasted after the
// command, in quotes or not, or in the file that is named, or, with
// nothing, one line asked for.
func keyText(args []string, in io.Reader, ask func()) (string, error) {
	if len(args) == 0 || len(args) == 1 && args[0] == "-" {
		ask()
		// A line more than one key has: two pasted lines are refused, not
		// cut to the first.
		b, err := io.ReadAll(io.LimitReader(firstLine(in, len(args) == 0), sshkey.MaxLine+1))
		return string(b), err
	}
	if len(args) == 1 && !strings.ContainsAny(strings.TrimSpace(args[0]), " \t\n") {
		f, err := os.Open(args[0])
		if err != nil {
			return "", err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, sshkey.MaxLine+1))
		return string(b), err
	}
	return strings.Join(args, " "), nil
}

// firstLine is in up to the end of its first line when a person types it,
// else the whole.
func firstLine(in io.Reader, typed bool) io.Reader {
	if f, ok := in.(*os.File); typed && ok && term.IsTerminal(int(f.Fd())) {
		l, _ := bufio.NewReader(in).ReadString('\n')
		return strings.NewReader(l)
	}
	return in
}

// keyReport says who can log in over SSH, and what to do for who cannot:
// after an upgrade from a release that took passwords, that is what an
// admin must know (D362).
func keyReport(list []sshAccount) string {
	var b strings.Builder
	var without, never, noPassword []string
	supers := 0
	for _, a := range list {
		if a.NoPassword {
			noPassword = append(noPassword, a.Name)
		}
		if a.Role != "superuser" {
			continue
		}
		supers++
		switch {
		case !a.SSH:
			never = append(never, a.Name)
		case len(a.Keys) == 0:
			without = append(without, a.Name)
		}
	}
	if len(without) > 0 {
		fmt.Fprintf(&b, "SSH accepts a public key and no password. These superusers have no key, so they cannot use SSH: %s.\n", strings.Join(without, ", "))
		fmt.Fprintf(&b, "  Add a key in the web interface (System, Users, select the name, then the tab SSH Keys), or here on the gateway:\n    vgw admin key add %s\n", without[0])
		fmt.Fprintf(&b, "  The web interface, the console and sudo accept the same password as before.\n")
	} else if supers > len(never) {
		fmt.Fprintln(&b, "SSH accepts a public key and no password. Each superuser who can log in over SSH has a key.")
	}
	if len(never) > 0 {
		fmt.Fprintf(&b, "These accounts can never log in over SSH, because no Linux account can have their name: %s.\n", strings.Join(never, ", "))
	}
	for _, n := range noPassword {
		fmt.Fprintf(&b, "The account %s has no password. Nobody changed the password that came with the product, and\n  that password does not work now. Set a password here on the gateway:\n    vgw admin password %s\n", n, n)
	}
	if len(list) == 0 {
		fmt.Fprintln(&b, "There is no account yet. Make the first account here on the gateway:\n    vgw admin create admin")
	}
	return b.String()
}

// keyCheck waits until what the accounts allow is in force, which takes a
// few seconds after an upgrade, and reports. It asks quietly meanwhile: the
// API server may be starting.
func keyCheck(wait time.Duration, out io.Writer) int {
	for end := time.Now().Add(wait); ; time.Sleep(time.Second) {
		m, status, err := localCall(map[string]string{"op": "list"}, 10*time.Second)
		if err == nil && status == http.StatusOK {
			if list, ready := sshAccounts(m); ready || time.Now().After(end) {
				problem := sshProblem(m)
				fmt.Fprint(out, problem, keyReport(list))
				if !ready {
					fmt.Fprintln(os.Stderr, "vgw: SSH does not use the keys yet. Examine: journalctl -u roswell-vgwd.service")
					return 1
				}
				if problem != "" {
					return 1
				}
				return 0
			}
		}
		if time.Now().After(end) {
			fmt.Fprintln(os.Stderr, "vgw: cannot connect to the API server. Make sure that vgwd runs and that you are root")
			return 1
		}
	}
}

// keyCheckWait: vgwd and the API server start again at an upgrade. The
// tests do not wait.
var keyCheckWait = time.Minute

func adminKey(a []string) int {
	bad := func() int { fmt.Fprint(os.Stderr, mistake(append([]string{"admin", "key"}, a...))); return 2 }
	accounts := func() ([]sshAccount, int) {
		m, rc := local(map[string]string{"op": "list"})
		if m == nil {
			return nil, rc
		}
		list, _ := sshAccounts(m)
		return list, 0
	}
	switch {
	case len(a) >= 1 && len(a) <= 2 && a[0] == "list":
		list, rc := accounts()
		if rc != 0 {
			return rc
		}
		shown := false
		for _, x := range list {
			if len(a) == 2 && x.Name != a[1] || len(a) == 1 && x.Role != "superuser" {
				continue
			}
			shown = true
			switch {
			case x.Role != "superuser":
				fmt.Printf("%s: no SSH. Only a superuser can log in over SSH\n", x.Name)
			case len(x.Keys) == 0:
				fmt.Printf("%s: no key, so no SSH\n", x.Name)
			default:
				fmt.Printf("%s:\n", x.Name)
			}
			for i, k := range x.Keys {
				name := k.Name
				if name == "" {
					name = "(no name)"
				}
				fmt.Printf("  %d  %s, %s, added %s\n     %s\n", i+1, name, k.Kind, k.Added.Local().Format("2006-01-02"), k.Fingerprint)
			}
		}
		if !shown {
			if len(a) == 2 {
				fmt.Fprintf(os.Stderr, "vgw: there is no account %s\n", a[1])
				return 1
			}
			fmt.Println("(there is no superuser)")
		}
		return 0
	case len(a) >= 2 && a[0] == "add":
		text, err := keyText(a[2:], os.Stdin, func() {
			if term.IsTerminal(int(os.Stdin.Fd())) {
				fmt.Printf("Type or paste the public key for %s. It is one line that starts with its type, for example ssh-ed25519:\n", a[1])
			}
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "vgw:", err)
			return 1
		}
		k, err := sshkey.Parse(text)
		if err != nil {
			fmt.Fprintln(os.Stderr, "vgw:", err)
			return 1
		}
		out, rc := local(map[string]string{"op": "key-add", "name": a[1], "key": text})
		if out == nil {
			return rc
		}
		if problem := sshProblem(out); problem != "" {
			fmt.Printf("The key is added to the account %s (%s, %s).\n", a[1], k.What, k.Fingerprint())
			fmt.Fprint(os.Stderr, problem)
			return 0
		}
		fmt.Printf("The key is added. %s can log in over SSH with it (%s, %s).\n", a[1], k.What, k.Fingerprint())
		return 0
	case len(a) == 3 && a[0] == "delete":
		fingerprint := a[2]
		if n, err := strconv.Atoi(a[2]); err == nil {
			list, rc := accounts()
			if rc != 0 {
				return rc
			}
			fingerprint = ""
			for _, x := range list {
				if x.Name == a[1] && n >= 1 && n <= len(x.Keys) {
					fingerprint = x.Keys[n-1].Fingerprint
				}
			}
			if fingerprint == "" {
				fmt.Fprintf(os.Stderr, "vgw: %s has no key %d. To see the keys, use: vgw admin key list %s\n", a[1], n, a[1])
				return 1
			}
		}
		if out, rc := local(map[string]string{"op": "key-delete", "name": a[1], "fingerprint": fingerprint}); out == nil {
			return rc
		}
		fmt.Printf("The key is deleted. The open SSH sessions of %s are stopped now.\n", a[1])
		return 0
	case len(a) == 1 && a[0] == "check":
		return keyCheck(keyCheckWait, os.Stdout)
	}
	return bad()
}
