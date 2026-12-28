// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The Troubleshooting pages (D261): a tab per tool, the tools' own text
// shown as it is and never as HTML, and the tools that send or record
// packets only for the roles that may.
func TestTroubleshootingPages(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	has := func(what, body string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", what, want)
			}
		}
	}
	get := func(path string) string { return b.do("GET", path, nil, "").Body.String() }
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", csrf)
		return b.do("POST", path, v, own)
	}
	if w := b.do("GET", "/troubleshooting", nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/troubleshooting/ping" {
		t.Errorf("the entry: %d %s", w.Code, w.Header().Get("Location"))
	}
	body := get("/troubleshooting/ping")
	has("ping", body, "<h1>Troubleshooting</h1>", `<svg class="icon"><use href="#i-pulse"/></svg>Troubleshooting</a>`, `<a href="/troubleshooting/ping" aria-current="page">Ping</a>`,
		`<a href="/troubleshooting/capture">Packet Capture</a>`, "<option>Management</option><option>VR-01</option><option>OUT-0001</option>", `name="count" type="text" inputmode="numeric" value="5"`,
		"The range is 1 to 20.", "The range is 1 to 65507.", `name="no_fragment" value="1" data-seg-yes`, `<button type="submit">Ping</button>`)
	if strings.Contains(body, "<h2>Result</h2>") {
		t.Error("a result before the tool ran")
	}
	w := post("/troubleshooting/ping", url.Values{"instance": {"VR-01"}, "target": {" 10.214.0.1 "}, "source": {""}, "count": {"3"}, "size": {"1400"}, "no_fragment": {"1"}})
	if api.gone != `POST /api/v1/troubleshooting/ping {"count":3,"instance":"VR-01","no_fragment":true,"size":1400,"source":"","target":"10.214.0.1"}` {
		t.Errorf("ping sent %s", api.gone)
	}
	// The form keeps what was typed; the tool's text is escaped.
	has("ping's result", w.Body.String(), "<h2>Result</h2>", "<code>ping -n 10.214.0.1</code>", `<pre class="box">64 bytes from &lt;10.214.0.1&gt;</pre>`, `<option selected>VR-01</option>`, `name="target" type="text" spellcheck="false" autocapitalize="none" required value="10.214.0.1"`, `value="1400"`, `data-seg-yes checked`)
	if w := post("/troubleshooting/ping", url.Values{"instance": {"VR-01"}, "target": {"bad"}}); !strings.Contains(w.Body.String(), "The destination must be an IPv4 or IPv6 address") || strings.Contains(w.Body.String(), "<h2>Result</h2>") {
		t.Error("a refused ping")
	}
	api.gone = ""
	if w := post("/troubleshooting/ping", url.Values{"instance": {"VR-01"}, "target": {"10.0.0.1"}, "count": {"many"}}); !strings.Contains(w.Body.String(), "The count must be a number that is 1 or more.") || api.gone != "" {
		t.Errorf("a count that is no number: sent %q", api.gone)
	}
	post("/troubleshooting/traceroute", url.Values{"instance": {"OUT-0001"}, "target": {"192.0.2.3"}, "probe": {"icmp"}})
	if api.gone != `POST /api/v1/troubleshooting/traceroute {"icmp":true,"instance":"OUT-0001","source":"","target":"192.0.2.3"}` {
		t.Errorf("traceroute sent %s", api.gone)
	}

	has("the ARP table", get("/troubleshooting/arp"), "<h2>ARP (IPv4)</h2>", "<h2>Neighbor Discovery (IPv6)</h2>", "<code>10.201.20.9</code></td><td><code>02:00:00:00:00:99</code>",
		`<span class="state down">failed</span>`, "<code>fe80::1</code>", "<td>Management</td>", `data-find="192.0.2.254  failed enx1 out-0001 out-0001"`)
	has("the counters", get("/troubleshooting/counters"), "<th class=\"num\">Rx Errors</th>", `<td class="num">1716554</td><td class="num">228364428</td><td class="num"><span class="state down">3</span></td>`, `<span class="state up">UP</span>`)

	body = get("/troubleshooting/route")
	if strings.Contains(body, "<h2>Result</h2>") {
		t.Error("a route before one was asked for")
	}
	has("a route", get("/troubleshooting/route?instance=VR-01&target=10.214.0.1"), `<th scope="row">Next Hop</th><td><code>169.254.9.2</code></td>`, "<code>169.254.9.1</code>", `<option selected>VR-01</option>`)
	has("no route", get("/troubleshooting/route?instance=VR-01&target=8.8.8.8"), "<strong>No route to 8.8.8.8 in VR-01.</strong>Network is unreachable")

	// The IKE log has one form, on Monitoring, Logs (D390). The tab IKE Log
	// of Troubleshooting leads there, and so does its address of before,
	// with what was asked for.
	has("the tab IKE Log", get("/troubleshooting/ping"), `<a href="/logs/ike">IKE Log</a>`)
	w = b.do("GET", "/troubleshooting/ike-log?vpn=site-b&contains=192.0.2.3&lines=50&show=vpn", nil, "")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/logs/ike?contains=192.0.2.3&lines=50&vpn=site-b" {
		t.Errorf("the address of before: %d to %q", w.Code, w.Header().Get("Location"))
	}
	if w := b.do("GET", "/troubleshooting/ike-log", nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/logs/ike" {
		t.Errorf("the address of before, with nothing asked: %d to %q", w.Code, w.Header().Get("Location"))
	}
	body = get("/logs/ike?contains=192.0.2.3&lines=50&vpn=site-b")
	has("the IKE log of a VPN Connection", body, "received packet: from 192.0.2.3[500]", `<option selected>site-b</option>`, `value="50"`, `<label for="contains">Contains</label>`)
	if strings.Contains(body, "Containing") {
		t.Error("the form of the logs still says Containing")
	}
	if api.gone != `POST /api/v1/troubleshooting/ike-log {"contains":"192.0.2.3","lines":50,"vpn":"site-b"}` {
		t.Errorf("the IKE log sent %s", api.gone)
	}
	// The Status tab of a VPN Connection that is not up leads to the same form.
	if page := get("/vpn/edit?name=site-b"); strings.Contains(page, "/troubleshooting/ike-log") {
		t.Error("the page of a VPN Connection leads to the form of before")
	}

	// The capture: the one kept is shown, run, downloaded and deleted.
	has("the capture", get("/troubleshooting/capture"), `<option value="TUN-0001">TUN-0001 (VR-01)</option>`, "The range is 1 to 1000.", "The range is 1 to 60.", "<h2>Capture</h2>", "2026-11-16 17:38:33", "<code>icmp</code>", "424 bytes",
		"ICMP echo request", "This shows the first 200 packets. The file has all the packets.", `<a class="button" href="/troubleshooting/capture/file">Download pcap</a>`, `name="action" value="delete">Delete</button>`)
	post("/troubleshooting/capture", url.Values{"action": {"run"}, "interface": {"TUN-0001"}, "filter": {"icmp"}, "packets": {"4"}, "seconds": {"9"}})
	if api.gone != `POST /api/v1/troubleshooting/capture {"filter":"icmp","interface":"TUN-0001","packets":4,"seconds":9}` {
		t.Errorf("capture sent %s", api.gone)
	}
	w = b.do("GET", "/troubleshooting/capture/file", nil, "")
	if w.Body.String() != "PCAPDATA" || w.Header().Get("Content-Disposition") != `attachment; filename="gw-test-TUN-0001-20261116-173833.pcap"` || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("the file: %q %q", w.Body.String(), w.Header().Get("Content-Disposition"))
	}
	if w := post("/troubleshooting/capture", url.Values{"action": {"delete"}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/troubleshooting/capture?done=deleted" || !strings.HasPrefix(api.gone, "POST /api/v1/troubleshooting/capture-delete") {
		t.Errorf("delete: %d, sent %s", w.Code, api.gone)
	}
	api.label = "no capture"
	if body := get("/troubleshooting/capture?done=deleted"); strings.Contains(body, "<h2>Capture</h2>") || !strings.Contains(body, "The packet capture was deleted.") {
		t.Error("the page after the deletion")
	}
	// A form without this session's token is refused.
	if w := b.do("POST", "/troubleshooting/ping", url.Values{"instance": {"VR-01"}, "target": {"10.0.0.1"}, "csrf": {"0"}}, own); w.Code != http.StatusForbidden {
		t.Errorf("a ping without the form token: %d", w.Code)
	}

	// A read-only role sees the tables, and no tool that sends or records.
	api.role = "read-only"
	api.gone = ""
	for _, tab := range []string{"ping", "traceroute", "capture"} {
		if body := get("/troubleshooting/" + tab); !strings.Contains(body, "Your role cannot run this tool.") || strings.Contains(body, `<form method="post" action="/troubleshooting/`) || strings.Contains(body, "<h2>Capture</h2>") {
			t.Errorf("read-only on %s", tab)
		}
	}
	if w := post("/troubleshooting/ping", url.Values{"instance": {"VR-01"}, "target": {"10.0.0.1"}}); w.Code != http.StatusForbidden || api.gone != "" {
		t.Errorf("read-only ping: %d, sent %q", w.Code, api.gone)
	}
	has("read-only ARP", get("/troubleshooting/arp"), "<code>10.201.20.9</code>")
}
