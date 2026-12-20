// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// An IKE SA is closed by its number, with --force: the daemon waits the
// whole seconds asked for the peer's answer, then removes it itself (D331).
func TestCloseIKESA(t *testing.T) {
	out := Instance{Kind: Outside, Number: 1}
	for _, tc := range []struct {
		wait     time.Duration
		said     string
		fail     bool
		args     string
		forced   bool
		hasError bool
	}{
		{wait: 5 * time.Second, args: "--terminate --ike-id 7 --force --timeout 5"},
		{wait: 1500 * time.Millisecond, args: "--terminate --ike-id 7 --force --timeout 2"},
		{wait: 0, args: "--terminate --ike-id 7 --force --uri", forced: true},
		// No answer in time: the daemon removed it without one.
		{wait: 5 * time.Second, said: "terminate failed: terminating SA failed\n", fail: true, args: "--timeout 5", forced: true},
		// Gone already.
		{wait: 5 * time.Second, said: "terminate failed: no matching SAs to terminate found\n", fail: true, args: "--timeout 5"},
		{wait: 5 * time.Second, said: "connecting to 'unix:///run/roswell/ike/VR-OUT-0001/charon.vici' failed: No such file or directory\n", fail: true, forced: true, hasError: true},
	} {
		var ran string
		var deadline time.Time
		l := &Linux{SysRoot: "/", run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			ran = name + " " + strings.Join(args, " ")
			deadline, _ = ctx.Deadline()
			if tc.fail {
				return []byte(tc.said), errors.New("exit status 1")
			}
			return []byte(tc.said), nil
		}}
		forced, err := l.CloseIKESA(context.Background(), out, 7, tc.wait)
		if forced != tc.forced || (err != nil) != tc.hasError {
			t.Errorf("wait %v, %q: forced %v, err %v", tc.wait, tc.said, forced, err)
		}
		if !strings.Contains(ran, "/usr/sbin/swanctl "+"--terminate --ike-id 7 --force") || !strings.Contains(ran, tc.args) ||
			!strings.Contains(ran, "--uri unix:///run/roswell/ike/VR-OUT-0001/charon.vici") {
			t.Errorf("ran %s", ran)
		}
		if tc.wait == 0 && strings.Contains(ran, "--timeout") {
			t.Errorf("waited: %s", ran)
		}
		// swanctl itself is given a time limit beyond the daemon's wait.
		if left := time.Until(deadline); deadline.IsZero() || left > tc.wait+11*time.Second {
			t.Errorf("deadline %v", deadline)
		}
	}
}
