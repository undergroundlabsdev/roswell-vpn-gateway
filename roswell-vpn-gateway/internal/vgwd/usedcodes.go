// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"encoding/json"
	"sort"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/totp"
)

// usedCodes carries the codes of second factors that were used between the
// API server and the cluster channel (D363): those used here to the other
// member, at once or when it is back, those used there to the API server.
// Only what could still log somebody in matters, so both are forgotten
// after usedFor, and neither is written anywhere but to the API server's
// own store. Each only goes up. The names that admins of a directory logged
// in with go the same way (D364).
type usedCodes struct {
	mu   sync.Mutex
	mine map[used]int64 // used here, as the API server says
	sent map[used]int64 // of these, what the other member has
	told map[used]int64 // used on the other member
	// wait: the other member did not answer; it is not tried before.
	wait time.Time
}

// used is what a time step is kept for: the codes of an account, or, with
// as, a name its admin logged in with.
type used struct{ name, as string }

const (
	// usedFor is well over the time a code is taken, also by a member whose
	// clock is some minutes off.
	usedFor = 10 * time.Minute
	// usedAgain is how long a member that does not answer is left alone.
	usedAgain = 3 * time.Second
)

func raiseUsed(m *map[used]int64, what used, step int64, now time.Time) {
	if *m == nil {
		*m = map[used]int64{}
	}
	oldest := totp.Step(now.Add(-usedFor))
	for n, s := range *m {
		if s < oldest {
			delete(*m, n)
		}
	}
	if step < oldest || what.name == "" || len(what.name) > 256 || len(what.as) > 256 {
		return
	}
	if was, ok := (*m)[what]; ok && step > was || !ok && len(*m) < cluster.MaxUsedCodes {
		(*m)[what] = step
	}
}

// here takes what the API server says was used. What came from the other
// member comes back this way, and is not sent to it again.
func (u *usedCodes) here(said []control.UsedCode, now time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, c := range said {
		if what := (used{c.Name, c.As}); u.told[what] < c.Step {
			raiseUsed(&u.mine, what, c.Step, now)
		}
	}
}

// there are the codes used on the other member.
func (u *usedCodes) there(now time.Time) []control.UsedCode {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := []control.UsedCode{}
	for what, step := range u.told {
		if step >= totp.Step(now.Add(-usedFor)) {
			out = append(out, control.UsedCode{Name: what.name, As: what.as, Step: step})
		}
	}
	return out
}

// wanted are the codes the other member is to be told of now.
func (u *usedCodes) wanted(now time.Time) []cluster.UsedCode {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := []cluster.UsedCode{}
	if now.Before(u.wait) {
		return out
	}
	for what, step := range u.mine {
		if step > u.sent[what] && step >= totp.Step(now.Add(-usedFor)) {
			out = append(out, cluster.UsedCode{Name: what.name, As: what.as, Step: step})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name+" "+out[i].As < out[j].Name+" "+out[j].As })
	return out
}

func (c *clusterCtl) askUsedCodesWanted(control.Request, *cluster.State) control.Response {
	c.mu.Lock()
	takes := c.seen.usedCodes
	c.mu.Unlock()
	if !takes {
		return answer([]cluster.UsedCode{})
	}
	return answer(c.d.accounts.used.wanted(time.Now()))
}

func (c *clusterCtl) askUsedCodesSent(req control.Request, _ *cluster.State) control.Response {
	var in cluster.UsedCodesSent
	if err := json.Unmarshal([]byte(req.Text), &in); err != nil {
		return fail("%v", err)
	}
	u, now := &c.d.accounts.used, time.Now()
	u.mu.Lock()
	defer u.mu.Unlock()
	if !in.OK {
		u.wait = now.Add(usedAgain)
		return control.Response{OK: true}
	}
	for _, x := range in.Used {
		raiseUsed(&u.sent, used{x.Name, x.As}, x.Step, now)
	}
	return control.Response{OK: true}
}

func (c *clusterCtl) askUsedCodesIn(req control.Request, _ *cluster.State) control.Response {
	var in []cluster.UsedCode
	if err := json.Unmarshal([]byte(req.Text), &in); err != nil {
		return fail("%v", err)
	}
	u, now := &c.d.accounts.used, time.Now()
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, x := range in {
		// A step far ahead is no code anybody could have used; taken, it
		// would keep the account's owner out until then.
		if x.Step <= totp.Step(now.Add(usedFor)) {
			raiseUsed(&u.told, used{x.Name, x.As}, x.Step, now)
		}
	}
	return control.Response{OK: true}
}
