// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// client talks to a server that stands in for the API server.
func client(t *testing.T, h http.HandlerFunc) apiClient {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return apiClient{c: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}}}
}

// F54 (D363): an answer that is cut off or is no answer is an error, not an
// empty one.
func TestAnAnswerThatIsNotUnderstoodIsAnError(t *testing.T) {
	status, body := 200, ""
	a := client(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	var out struct {
		Routes []string `json:"routes"`
	}
	long := `{"routes":["` + strings.Repeat("x", 5<<20) + `"]}`
	for _, c := range []struct {
		what   string
		status int
		body   string
		ok     bool
	}{{"a table", 200, `{"routes":["10.0.0.0/8"]}`, true}, {"one of 5 MB", 200, long, true}, {"one that is cut", 200, long[:1000], false}, {"nothing", 200, "", false},
		{"more than is read", 200, `{"routes":["` + strings.Repeat("x", maxAnswer) + `"]}`, false}, {"a refusal", 403, `{"error":"forbidden"}`, true}, {"a refusal without words", 502, "bad gateway", true}} {
		status, body, out.Routes = c.status, c.body, nil
		got, err := a.Do("GET", "/x", "", nil, &out)
		if (err == nil) != c.ok || err == nil && got != c.status {
			t.Errorf("%s: %d %.200v", c.what, got, err)
		}
		if c.ok && c.status == 200 && len(out.Routes) != 1 {
			t.Errorf("%s: shown as empty", c.what)
		}
	}
}

// The revision of the candidate a change is made from goes along (D363).
func TestTheRevisionGoesAlong(t *testing.T) {
	var got http.Header
	a := client(t, func(w http.ResponseWriter, r *http.Request) { got = r.Header; _, _ = w.Write([]byte("{}")) })
	for token, want := range map[string][2]string{"tok": {"Bearer tok", ""}, "tok 12": {"Bearer tok", `"12"`}, "": {"", ""}} {
		if _, err := a.Do("PUT", "/x", token, nil, &struct{}{}); err != nil {
			t.Fatal(err)
		}
		if got.Get("Authorization") != want[0] || got.Get("If-Match") != want[1] {
			t.Errorf("%q: %q %q", token, got.Get("Authorization"), got.Get("If-Match"))
		}
	}
}
