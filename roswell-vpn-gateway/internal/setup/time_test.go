// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package setup

import (
	"slices"
	"testing"
)

// The Date and time screen's choice (D372): ntp.org by default, the
// servers typed, or off. Answers kept by an earlier release name servers
// without a choice: those servers are the choice.
func TestAnswersTime(t *testing.T) {
	for _, c := range []struct {
		name    string
		a       Answers
		servers []string
		off     bool
	}{
		{"nothing chosen", Answers{}, nil, false},
		{"ntp.org", Answers{TimeMode: TimeDefault, Servers: []string{"ntp.example.com"}}, nil, false},
		{"servers", Answers{TimeMode: TimeServers, Servers: []string{"ntp.example.com", "192.0.2.123"}}, []string{"ntp.example.com", "192.0.2.123"}, false},
		{"off", Answers{TimeMode: TimeOff, Servers: []string{"ntp.example.com"}}, nil, true},
		{"an earlier release's answers", Answers{Servers: []string{"ntp.example.com"}}, []string{"ntp.example.com"}, false},
	} {
		got := c.a.Time()
		if !slices.Equal(got.Servers, c.servers) || got.Off != c.off {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}
