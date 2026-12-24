// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package alerts

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
)

// selfSigned makes a CA certificate for 127.0.0.1 that a test server uses
// as its own, and its PEM for the trust of the client.
func selfSigned(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func trustOnly(name string, p []byte) Trust {
	return func(n string) ([]byte, error) {
		if n != name {
			return nil, fmt.Errorf("there is no trusted CA %q", n)
		}
		return p, nil
	}
}

var at = time.Date(2026, 12, 23, 14, 5, 0, 0, time.UTC)

func downAlert() Alert {
	return Alert{Event: config.AlertVPN, Gateway: "gw1", Object: "site-b", State: StateDown, Time: at,
		Text: "VPN Connection site-b is down. It has no tunnel to its peer since 14:04."}
}

// The JSON of a webhook has the six fields, and the mail says the same in
// plain text (D375).
func TestTheMessage(t *testing.T) {
	a := downAlert()
	var got map[string]string
	if err := json.Unmarshal(a.JSON(), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"event": "vpn", "gateway": "gw1", "object": "site-b", "state": "down", "time": "2026-12-23T14:05:00Z", "text": a.Text}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("JSON %v, want %v", got, want)
	}
	if s := a.Subject(); s != "[Roswell gw1] VPN Connection site-b is down" {
		t.Errorf("subject %q", s)
	}
	m := string(a.Mail("gateway@lab.test", []string{"noc@lab.test", "ops@lab.test"}))
	for _, w := range []string{"From: gateway@lab.test\r\n", "To: noc@lab.test, ops@lab.test\r\n", "Subject: [Roswell gw1] VPN Connection site-b is down\r\n",
		"Content-Type: text/plain; charset=utf-8\r\n", "Date: Wed, 23 Dec 2026 14:05:00 +0000\r\n", "Message-ID: <", "\r\n\r\nVPN Connection site-b is down.",
		"Gateway: gw1", "Event:   vpn", "Object:  site-b", "State:   down", "Time:    2026-12-23 14:05:00 UTC"} {
		if !strings.Contains(m, w) {
			t.Errorf("the mail lacks %q:\n%s", w, m)
		}
	}
	// A line break in a text never makes a header of its own.
	a.Object = "x\r\nBcc: evil@attacker.test"
	if s := a.Subject(); strings.ContainsAny(s, "\r\n") {
		t.Errorf("subject %q", s)
	}
	if m := string(a.Mail("gateway@lab.test", []string{"noc@lab.test"})); strings.Contains(m, "\r\nBcc:") {
		t.Errorf("a header was added:\n%s", m)
	}
}

// A webhook gets one HTTPS POST with the JSON, signed with the secret, from
// a server whose certificate the trusted CA issued; it follows no redirect.
func TestWebhook(t *testing.T) {
	var mu sync.Mutex
	var body []byte
	var hdr http.Header
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ = io.ReadAll(r.Body)
		hdr = r.Header.Clone()
		switch r.URL.Path {
		case "/moved":
			http.Redirect(w, r, "https://elsewhere.test/", http.StatusFound)
		case "/broken":
			http.Error(w, "no", http.StatusInternalServerError)
		}
	}))
	cert, p := selfSigned(t)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	ctx := context.Background()
	w := &config.AlertWebhook{URL: srv.URL + "/hook", TrustedCA: "hooks-ca", Secret: "a-webhook-secret-of-24-chars"}
	if err := SendWebhook(ctx, w, trustOnly("hooks-ca", p), downAlert()); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte(w.Secret))
	mac.Write(body)
	if got := hdr.Get("X-Roswell-Signature-256"); got != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Errorf("signature %q", got)
	}
	if hdr.Get("Content-Type") != "application/json" || hdr.Get("X-Roswell-Event") != "vpn" || string(body) != string(downAlert().JSON()) {
		t.Errorf("%v %s", hdr, body)
	}
	// Without a secret: no signature.
	w.Secret = ""
	if err := SendWebhook(ctx, w, trustOnly("hooks-ca", p), downAlert()); err != nil || hdr.Get("X-Roswell-Signature-256") != "" {
		t.Errorf("%v %v", err, hdr)
	}
	// The public CAs do not know this server.
	if err := SendWebhook(ctx, &config.AlertWebhook{URL: srv.URL + "/hook"}, nil, downAlert()); err == nil {
		t.Error("a certificate that no trusted CA issued was accepted")
	}
	for path, want := range map[string]string{"/moved": "302", "/broken": "500"} {
		err := SendWebhook(ctx, &config.AlertWebhook{URL: srv.URL + path, TrustedCA: "hooks-ca"}, trustOnly("hooks-ca", p), downAlert())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		}
	}
}

// smtpServer is a small SMTP server for one test: STARTTLS, AUTH PLAIN and
// LOGIN, and what it was given.
type smtpServer struct {
	ln        net.Listener
	tls       *tls.Config
	noTLS     bool // offers no STARTTLS
	implicit  bool // TLS from the start
	mu        sync.Mutex
	auth      string
	from      string
	rcpt      []string
	data      string
	plainUsed bool
}

func (s *smtpServer) serve(t *testing.T) {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.conn(c)
	}
}

func (s *smtpServer) conn(c net.Conn) {
	defer c.Close()
	if s.implicit {
		c = tls.Server(c, s.tls)
	}
	tp := textproto.NewConn(c)
	secure := s.implicit
	_ = tp.PrintfLine("220 test ESMTP")
	for {
		ln, err := tp.ReadLine()
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.Fields(ln + " x")[0])
		switch cmd {
		case "EHLO", "HELO":
			ext := []string{"250-test"}
			if !secure && !s.noTLS {
				ext = append(ext, "250-STARTTLS")
			}
			_ = tp.PrintfLine("%s\r\n250 AUTH PLAIN LOGIN", strings.Join(ext, "\r\n"))
		case "STARTTLS":
			_ = tp.PrintfLine("220 go ahead")
			tc := tls.Server(c, s.tls)
			if tc.Handshake() != nil {
				return
			}
			c, tp, secure = tc, textproto.NewConn(tc), true
		case "AUTH":
			f := strings.Fields(ln)
			s.mu.Lock()
			if len(f) == 3 && f[1] == "PLAIN" {
				b, _ := base64.StdEncoding.DecodeString(f[2])
				s.auth, s.plainUsed = string(b), secure
			}
			s.mu.Unlock()
			_ = tp.PrintfLine("235 ok")
		case "MAIL":
			s.mu.Lock()
			s.from = ln
			s.mu.Unlock()
			_ = tp.PrintfLine("250 ok")
		case "RCPT":
			s.mu.Lock()
			s.rcpt = append(s.rcpt, ln)
			s.mu.Unlock()
			_ = tp.PrintfLine("250 ok")
		case "DATA":
			_ = tp.PrintfLine("354 go")
			b, _ := tp.ReadDotBytes()
			s.mu.Lock()
			s.data = string(b)
			s.mu.Unlock()
			_ = tp.PrintfLine("250 queued")
		case "QUIT":
			_ = tp.PrintfLine("221 bye")
			return
		default:
			_ = tp.PrintfLine("502 no")
		}
	}
}

func newSMTP(t *testing.T, noTLS, implicit bool) (*smtpServer, []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert, p := selfSigned(t)
	s := &smtpServer{ln: ln, tls: &tls.Config{Certificates: []tls.Certificate{cert}}, noTLS: noTLS, implicit: implicit}
	go s.serve(t)
	t.Cleanup(func() { ln.Close() })
	return s, p
}

func (s *smtpServer) got() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data
}

func (s *smtpServer) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// An email goes through STARTTLS (the default) or TLS, logs in only with
// TLS, and goes to each recipient.
func TestEmail(t *testing.T) {
	ctx := context.Background()
	s, p := newSMTP(t, false, false)
	e := &config.AlertEmail{Server: "127.0.0.1", Port: s.port(), TrustedCA: "mail-ca", User: "roswell", Password: "the-password",
		From: "gateway@lab.test", To: []string{"noc@lab.test", "ops@lab.test"}}
	if err := SendEmail(ctx, e, trustOnly("mail-ca", p), downAlert()); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if s.auth != "\x00roswell\x00the-password" || !s.plainUsed || s.from != "MAIL FROM:<gateway@lab.test>" ||
		strings.Join(s.rcpt, ",") != "RCPT TO:<noc@lab.test>,RCPT TO:<ops@lab.test>" || !strings.Contains(s.data, "Subject: [Roswell gw1] VPN Connection site-b is down") {
		t.Errorf("auth %q tls %v from %q rcpt %q\n%s", s.auth, s.plainUsed, s.from, s.rcpt, s.data)
	}
	s.mu.Unlock()
	// A server that offers no STARTTLS gets no mail and no password.
	s2, p2 := newSMTP(t, true, false)
	e2 := *e
	e2.Port = s2.port()
	if err := SendEmail(ctx, &e2, trustOnly("mail-ca", p2), downAlert()); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("no STARTTLS: %v", err)
	}
	s2.mu.Lock()
	defer s2.mu.Unlock()
	if s2.auth != "" || s2.data != "" {
		t.Error("sent without TLS")
	}
	// TLS from the start.
	s3, p3 := newSMTP(t, false, true)
	e3 := *e
	e3.Port, e3.Security = s3.port(), config.AlertTLS
	if err := SendEmail(ctx, &e3, trustOnly("mail-ca", p3), downAlert()); err != nil || s3.got() == "" {
		t.Errorf("TLS: %v", err)
	}
	// Without TLS and without a login, to a relay of the network.
	s4, _ := newSMTP(t, true, false)
	e4 := &config.AlertEmail{Server: "127.0.0.1", Port: s4.port(), Security: config.AlertNoTLS, From: "gateway@lab.test", To: []string{"noc@lab.test"}}
	if err := SendEmail(ctx, e4, nil, downAlert()); err != nil || s4.got() == "" {
		t.Errorf("no TLS: %v", err)
	}
	// Nobody answers: an error in time, not a wait.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	e5 := *e4
	e5.Port = port
	if err := SendEmail(ctx, &e5, nil, downAlert()); err == nil {
		t.Error("no server, no error")
	}
}

// fakeSend records what would be sent and fails while told to.
type fakeSend struct {
	mu   sync.Mutex
	sent []Alert
	fail int // the next tries that fail
	ch   chan struct{}
}

func (f *fakeSend) send(_ context.Context, channel string, _ *config.Alerts, a Alert) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail > 0 {
		f.fail--
		return errors.New("connection refused")
	}
	f.sent = append(f.sent, a)
	return nil
}

func (f *fakeSend) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

var onSettings = &config.Alerts{Enabled: true, Webhook: &config.AlertWebhook{URL: "https://hooks.lab.test/x"}}

func testAlerter(t *testing.T, dir string, now *time.Time) (*Alerter, *fakeSend) {
	t.Helper()
	f := &fakeSend{}
	a := New(dir, func() string { return "gw1" })
	a.now = func() time.Time { return *now }
	a.sendOne = f.send
	a.waits = []time.Duration{time.Millisecond, time.Millisecond}
	a.SetSettings(onSettings)
	return a, f
}

// One alert per event and object in its time (no storms): a state that
// changes sends once; the first state "up" sends nothing; a day for what
// is said each day; once for what happens once. A restart of vgwd keeps
// what was sent.
func TestOneAlertPerEventAndObject(t *testing.T) {
	dir := t.TempDir()
	now := at
	a, _ := testAlerter(t, dir, &now)
	ev := func(event, object, state string) Alert {
		return Alert{Event: event, Object: object, State: state, Text: object + " is " + state + "."}
	}
	steps := []struct {
		after time.Duration
		a     Alert
		want  bool
	}{
		{0, ev(config.AlertVPN, "site-b", StateUp), false},           // the first look: nothing to say
		{0, ev(config.AlertVPN, "site-b", StateDown), true},          // down
		{0, ev(config.AlertVPN, "site-b", StateDown), false},         // still down
		{time.Minute, ev(config.AlertVPN, "site-b", StateUp), false}, // up too soon after: later
		{MinGap, ev(config.AlertVPN, "site-b", StateUp), true},
		{0, ev(config.AlertVPN, "site-c", StateDown), true}, // another object
		{0, ev(config.AlertExpiry, "certificate gw1", StateExpires), true},
		{time.Hour, ev(config.AlertExpiry, "certificate gw1", StateExpires), false},
		{24 * time.Hour, ev(config.AlertExpiry, "certificate gw1", StateExpires), true},
		{0, ev(config.AlertUpdateFailed, "2026-12-23T03:00:00Z", StateFailed), true},
		{48 * time.Hour, ev(config.AlertUpdateFailed, "2026-12-23T03:00:00Z", StateFailed), false},
	}
	for i, s := range steps {
		now = now.Add(s.after)
		if got := a.Raise(s.a); got != s.want {
			t.Errorf("step %d %+v: sent %v, want %v", i, s.a, got, s.want)
		}
	}
	// A new start reads what was sent.
	b, _ := testAlerter(t, dir, &now)
	if b.Raise(ev(config.AlertUpdateFailed, "2026-12-23T03:00:00Z", StateFailed)) || b.Raise(ev(config.AlertVPN, "site-c", StateDown)) {
		t.Error("a restart forgot what was sent")
	}
	if !b.Raise(ev(config.AlertVPN, "site-c", StateUp)) {
		t.Error("a restart forgot that site-c is down")
	}
	// A VPN Connection that is no longer monitored is forgotten.
	now = now.Add(MinGap)
	b.Raise(ev(config.AlertVPN, "site-c", StateDown))
	b.Forget(config.AlertVPN, map[string]bool{"site-b": true})
	if b.Raise(ev(config.AlertVPN, "site-c", StateUp)) {
		t.Error("a forgotten object said it is up")
	}
	// Off: an event that is off, and alerts that are disabled, send nothing.
	b.SetSettings(&config.Alerts{Enabled: true, Webhook: onSettings.Webhook, Off: []string{config.AlertVPN}})
	if b.Raise(ev(config.AlertVPN, "site-x", StateDown)) {
		t.Error("an event that is off sent an alert")
	}
	b.SetSettings(nil)
	if b.Raise(ev(config.AlertWatchdog, "roswell-ike", StateTask)) {
		t.Error("alerts that are disabled sent one")
	}
	info, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file of the alerts: %v %v", info, err)
	}
}

// Many events at the same time send no more than StormMax alerts in
// StormWindow; the rest wait for a later look.
func TestNoStorm(t *testing.T) {
	now := at
	a, _ := testAlerter(t, t.TempDir(), &now)
	sent := 0
	for i := 0; i < StormMax+10; i++ {
		if a.Raise(Alert{Event: config.AlertVPN, Object: fmt.Sprintf("vpn-%d", i), State: StateDown, Text: "down"}) {
			sent++
		}
	}
	if sent != StormMax {
		t.Errorf("sent %d", sent)
	}
	now = now.Add(StormWindow)
	if !a.Raise(Alert{Event: config.AlertVPN, Object: "vpn-29", State: StateDown, Text: "down"}) {
		t.Error("a held alert is not sent later")
	}
}

// A failed send is tried again, then recorded with the reason; the status
// shows each alert and its result, the newest first.
func TestRetriesAndStatus(t *testing.T) {
	now := at
	a, f := testAlerter(t, t.TempDir(), &now)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	f.mu.Lock()
	f.fail = 2
	f.mu.Unlock()
	a.Raise(downAlert())
	waitFor(t, func() bool { return f.count() == 1 })
	f.mu.Lock()
	f.fail = 10
	f.mu.Unlock()
	a.Raise(Alert{Event: config.AlertWatchdog, Object: "roswell-ike-VR-OUT-0001.service", State: StateTask, Text: "task"})
	waitFor(t, func() bool { st := a.Status(); return len(st) == 2 && len(st[0].Results) == 1 })
	st := a.Status()
	if r := st[0].Results[0]; st[0].Event != config.AlertWatchdog || r.Channel != ChannelWebhook || r.Tries != Tries || !strings.Contains(r.Error, "connection refused") {
		t.Errorf("failed: %+v", st[0])
	}
	if r := st[1].Results[0]; r.Error != "" || r.Tries != 3 || st[1].Gateway != "gw1" {
		t.Errorf("sent on the third try: %+v", st[1])
	}
}

// A test alert goes out at once with the settings it is given (the
// candidate's), each way one time, and its result is answered.
func TestTestAlert(t *testing.T) {
	now := at
	a, f := testAlerter(t, t.TempDir(), &now)
	f.mu.Lock()
	f.fail = 1
	f.mu.Unlock()
	two := &config.Alerts{Enabled: false, Webhook: onSettings.Webhook, Email: &config.AlertEmail{Server: "mail.lab.test", From: "a@lab.test", To: []string{"b@lab.test"}}}
	res := a.Test(context.Background(), two, "alice")
	if len(res) != 2 || res[0].Channel != ChannelEmail || res[0].Error == "" || res[1].Error != "" {
		t.Fatalf("%+v", res)
	}
	if f.sent[0].Event != EventTest || !strings.Contains(f.sent[0].Text, "This is a test alert from gw1, sent by alice.") {
		t.Errorf("%+v", f.sent[0])
	}
	if st := a.Status(); len(st) != 1 || st[0].Event != EventTest {
		t.Errorf("status %+v", st)
	}
	if res := a.Test(context.Background(), &config.Alerts{}, "alice"); len(res) != 1 || !strings.Contains(res[0].Error, "no email server and no webhook") {
		t.Errorf("nothing set: %+v", res)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("not in time")
}

// An alert raised before vgwd's first look knows the settings is held, and
// raised when they come: a scheduled update that failed is told at start.
func TestAnAlertBeforeTheSettingsWaits(t *testing.T) {
	now := at
	a := New(t.TempDir(), func() string { return "gw1" })
	a.now = func() time.Time { return now }
	if a.Raise(Alert{Event: config.AlertUpdateFailed, Object: "run-1", State: StateFailed, Text: "failed"}) {
		t.Fatal("sent without settings")
	}
	a.SetSettings(onSettings)
	if st := a.Status(); len(st) != 1 || st[0].Object != "run-1" {
		t.Errorf("not raised when the settings came: %+v", st)
	}
	// Settings that are off: an alert is not held.
	a.SetSettings(nil)
	a.Raise(Alert{Event: config.AlertUpdateFailed, Object: "run-2", State: StateFailed, Text: "failed"})
	a.SetSettings(onSettings)
	if st := a.Status(); len(st) != 1 {
		t.Errorf("held while off: %+v", st)
	}
}
