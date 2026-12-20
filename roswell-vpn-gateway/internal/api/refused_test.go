// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
)

// F6, F7 (D361): a refused login gets one answer, after the same work,
// whoever the name is: one question to the directory, about nobody when it
// is not to hear what was typed, and one password hash. So neither the
// answer nor the time says which names are the gateway's own.
func TestARefusedLoginSaysNothingOfTheName(t *testing.T) {
	for _, down := range []bool{false, true} {
		e, d := withDirectory(t, true)
		e.create("alice", accounts.RoleSuperuser)
		e.create("bob", accounts.RoleSuperuser)
		login(e, "dora", dirPW)
		// Each from an address of its own, which the case below has too: the
		// limit of a source over all names is another matter.
		try := func(from int, name, password string) (int, map[string]any) {
			return e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": name, "password": password, "from": fmt.Sprintf("198.51.100.%d", from)})
		}
		login(e, "oscar", dirPW)
		for i := 0; i < accounts.MaxFailures; i++ {
			try(3, "bob", "guess")
			try(6, "oscar", "guess")
			try(9, "ghost", "guess")
		}
		d.down = down
		cases := []struct{ what, name, password string }{
			{"the gateway's own, wrong password", "alice", "guess"},
			{"the gateway's own, no password", "alice", ""},
			{"the gateway's own, refused from there", "bob", "guess"},
			{"somebody outside, wrong password", "dora", "guess"},
			{"somebody outside, no password", "dora", ""},
			{"somebody outside, refused from there", "oscar", "guess"},
			{"nobody", "norma", "guess"},
			{"nobody, no password", "norma", ""},
			{"nobody, refused from there", "ghost", "guess"},
			{"no name at all", "a)(b", "guess"},
			{"nothing", "", ""},
		}
		want := ""
		for i, c := range cases {
			d.asked = nil
			code, out := try(i+1, c.name, c.password)
			got := fmt.Sprint(code, out)
			if want == "" {
				want = got
				if code != http.StatusUnauthorized || strings.Contains(got, "cannot reach") != down {
					t.Fatalf("directory down %v: %s", down, got)
				}
			}
			if got != want {
				t.Errorf("directory down %v, %s: %s, not %s", down, c.what, got, want)
			}
			_, ghost := e.s.guessTry("ghost", "198.51.100.9")
			if c.name == "bob" && e.s.Accounts.Refused("bob", "198.51.100.3") == nil || c.name == "oscar" && e.s.Accounts.Refused("oscar", "198.51.100.6") == nil ||
				c.name == "ghost" && ghost == nil {
				t.Errorf("%s: it is not", c.what)
			}
			if len(d.asked) != 1 {
				t.Errorf("directory down %v, %s: the directory was asked %d times", down, c.what, len(d.asked))
			}
			if own := c.name == "alice" || c.name == "bob"; own && d.asked[0] == c.name {
				t.Errorf("the directory was told a name of the gateway's own: %v", d.asked)
			}
		}
		// None gets by without a turn at the password hash.
		wait := hashWait
		hashWait = time.Millisecond
		h := e.s.limits().hashing
		for len(h) < cap(h) {
			h <- struct{}{}
		}
		for i, c := range cases {
			if code, out := try(i+1, c.name, c.password); code != http.StatusServiceUnavailable || out["error"] != "busy" {
				t.Errorf("%s: refused without the password hash: %d %v", c.what, code, out)
			}
		}
		hashWait = wait
	}
}

// What is left of a difference goes under in a step of time.
func TestARefusedLoginIsAnsweredAtAStep(t *testing.T) {
	defer func(d time.Duration) { refusalStep = d }(refusalStep)
	refusalStep = 100 * time.Millisecond
	e, _ := withDirectory(t, true)
	e.create("alice", accounts.RoleSuperuser)
	for _, name := range []string{"alice", "nobody"} {
		began := time.Now()
		login(e, name, "guess")
		if took := time.Since(began); took < refusalStep {
			t.Errorf("%s was refused after %v", name, took)
		}
	}
}
