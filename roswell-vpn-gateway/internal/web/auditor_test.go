// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The auditor sees the logs only (SPEC §9). Its login led to the Overview,
// which it may not read, below a menu of pages that all refuse it. Now its
// menu holds what it can use, and its login leads to the logs (D389).
func TestAuditorStartsAtTheLogsWithItsOwnMenu(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	api.role = "auditor"
	b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"right"}}, own)
	b.do("POST", "/login/code", url.Values{"code": {"123456"}}, own)
	w := b.do("GET", "/status", nil, "")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/logs" {
		t.Fatalf("the Overview for an auditor: %d to %q", w.Code, w.Header().Get("Location"))
	}
	w = b.do("GET", "/logs", nil, "")
	if next := w.Header().Get("Location"); w.Code == http.StatusSeeOther && next != "" {
		w = b.do("GET", next, nil, "")
	}
	body := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("the logs: %d", w.Code)
	}
	_, menu, _ := strings.Cut(body, `<nav aria-label="Sections">`)
	menu, _, _ = strings.Cut(menu, "</aside>")
	for _, want := range []string{`href="/logs"`, `href="/settings"`, "Logs"} {
		if !strings.Contains(menu, want) {
			t.Errorf("the auditor's menu lacks %q", want)
		}
	}
	for _, not := range []string{`href="/status"`, `href="/vpn"`, `href="/interfaces"`, `href="/routing"`, `href="/objects/addresses"`, `href="/management/names"`, `href="/maintenance/updates"`,
		`href="/troubleshooting/ping"`, `href="/management/alerts"`, `href="/changes/history"`, `href="/filter"`, `href="/changes"`, `href="/config"`, `href="/users"`} {
		if strings.Contains(menu, not) {
			t.Errorf("the auditor's menu has %q, a page that refuses this role", not)
		}
	}

	// Every other role keeps the whole menu and starts at the Overview.
	b2, api2, _ := newBrowser(t, true)
	api2.role = "read-only"
	b2.in()
	w = b2.do("GET", "/status", nil, "")
	if w.Code != http.StatusOK {
		t.Fatalf("the Overview for the role read-only: %d", w.Code)
	}
	for _, want := range []string{`href="/status"`, `href="/vpn"`, `href="/management/names"`, `href="/logs"`, `href="/config"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the menu of the role read-only lacks %q", want)
		}
	}
}
