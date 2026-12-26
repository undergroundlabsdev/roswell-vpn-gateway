// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"roswell-vpn-gateway/internal/config"
)

// How long one try of each way may take.
const (
	EmailTimeout   = 30 * time.Second
	WebhookTimeout = 15 * time.Second
)

// Trust gives a trusted CA of the PKI by its name, as PEM.
type Trust func(name string) ([]byte, error)

// clean puts a space in place of each control character: a text never
// makes a header or a line of its own.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// JSON is the body of a webhook: event, gateway, object, state, time and text.
func (a Alert) JSON() []byte {
	b, _ := json.Marshal(struct {
		Event   string `json:"event"`
		Gateway string `json:"gateway"`
		Object  string `json:"object"`
		State   string `json:"state"`
		Time    string `json:"time"`
		Text    string `json:"text"`
	}{a.Event, a.Gateway, a.Object, a.State, a.Time.UTC().Format(time.RFC3339), a.Text})
	return b
}

// Subject is the subject of the email: the gateway, then what happened.
func (a Alert) Subject() string {
	return clean("[Roswell " + a.Gateway + "] " + a.Headline())
}

// Headline says in a few words what happened.
func (a Alert) Headline() string {
	switch a.Event {
	case config.AlertVPN:
		return "VPN Connection " + a.Object + " is " + a.State
	case config.AlertCluster:
		if a.State == StateDown {
			return "The cluster member " + a.Object + " does not answer"
		}
		return "The cluster member " + a.Object + " answers again"
	case config.AlertExpiry:
		if a.State == StateExpired {
			return a.Object + " has expired"
		}
		return a.Object + " expires soon"
	case config.AlertUpdates:
		return "Updates wait"
	case config.AlertRestart:
		return "A restart is necessary"
	case config.AlertUpdateFailed:
		return "A scheduled update failed"
	case config.AlertWatchdog:
		return "The watchdog left a task for an admin"
	case EventTest:
		return "Test alert"
	}
	return a.Event + " " + a.Object + " " + a.State
}

// Mail is the whole email: headers and plain text, lines ended by CRLF.
// host is the full name of the gateway, for the Message-ID.
func (a Alert) Mail(host, from string, to []string) []byte {
	var id [12]byte
	_, _ = rand.Read(id[:])
	if !config.IsHostName(host) {
		host = "roswell.invalid"
	}
	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + clean(v) + "\r\n") }
	h("From", from)
	h("To", strings.Join(to, ", "))
	h("Subject", mime.QEncoding.Encode("utf-8", a.Subject()))
	h("Date", a.Time.Format(time.RFC1123Z))
	h("Message-ID", "<"+hex.EncodeToString(id[:])+"@"+host+">")
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "quoted-printable")
	h("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	text := a.Text + "\n\n" +
		"Gateway: " + clean(a.Gateway) + "\n" +
		"Event:   " + clean(a.Event) + "\n" +
		"Object:  " + clean(a.Object) + "\n" +
		"State:   " + clean(a.State) + "\n" +
		"Time:    " + a.Time.UTC().Format("2006-01-02 15:04:05 UTC") + "\n\n" +
		"The Roswell VPN Gateway sent this message. To change the alerts, go to Monitoring, Alerts.\n"
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
	_ = qp.Close()
	return b.Bytes()
}

// tlsFor is the TLS of a connection to host: the trusted CA of the PKI
// named, or the public CAs of the operating system.
func tlsFor(host, ca string, trust Trust) (*tls.Config, error) {
	conf := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if ca == "" {
		return conf, nil
	}
	if trust == nil {
		return nil, fmt.Errorf("the gateway cannot get the trusted CA %q", ca)
	}
	p, err := trust(ca)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(p) {
		return nil, fmt.Errorf("the trusted CA %q is not a certificate", ca)
	}
	conf.RootCAs = pool
	return conf, nil
}

// loginAuth is AUTH LOGIN, for a server that does not offer PLAIN. As
// net/smtp's PLAIN, it sends nothing on a connection without TLS.
type loginAuth struct{ user, password string }

func (l loginAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("the connection has no TLS")
	}
	return "LOGIN", nil, nil
}

func (l loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(string(from))) {
	case "username:", "user name", "username":
		return []byte(l.user), nil
	case "password:", "password":
		return []byte(l.password), nil
	}
	return nil, fmt.Errorf("the server asked %q", from)
}

// SendEmail sends one alert as an email. host is the full name of the
// gateway (host name and domain), for EHLO and the Message-ID (D386).
func SendEmail(ctx context.Context, e *config.AlertEmail, trust Trust, host string, a Alert) error {
	ctx, cancel := context.WithTimeout(ctx, EmailTimeout)
	defer cancel()
	sec := e.SecurityOf()
	conf, err := tlsFor(e.Server, e.TrustedCA, trust)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(e.Server, strconv.Itoa(e.PortOf()))
	var conn net.Conn
	if sec == config.AlertTLS {
		conn, err = (&tls.Dialer{NetDialer: &net.Dialer{}, Config: conf}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, e.Server)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	hello := host
	if !config.IsHostName(hello) {
		hello = "localhost"
	}
	if err := c.Hello(hello); err != nil {
		return err
	}
	if sec == config.AlertSTARTTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the server does not offer STARTTLS. The gateway sends nothing without TLS")
		}
		if err := c.StartTLS(conf); err != nil {
			return err
		}
	}
	if e.User != "" {
		ok, mechs := c.Extension("AUTH")
		if !ok {
			return errors.New("the server does not offer a login (AUTH)")
		}
		var auth smtp.Auth = smtp.PlainAuth("", e.User, e.Password, e.Server)
		if !strings.Contains(" "+strings.ToUpper(mechs)+" ", " PLAIN ") && strings.Contains(" "+strings.ToUpper(mechs)+" ", " LOGIN ") {
			auth = loginAuth{e.User, e.Password}
		}
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("the login failed: %v", err)
		}
	}
	if err := c.Mail(e.From); err != nil {
		return err
	}
	for _, to := range e.To {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("recipient %s: %v", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(a.Mail(host, e.From, e.To)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The server took the mail (250 after the data): it is sent. An error
	// of QUIT after that does not make deliver send it again (D386).
	_ = c.Quit()
	return nil
}

// SendWebhook sends one alert in an HTTPS POST.
func SendWebhook(ctx context.Context, w *config.AlertWebhook, trust Trust, a Alert) error {
	u, err := url.Parse(w.URL)
	if err != nil || u.Scheme != "https" {
		return errors.New("the webhook URL is not an https:// URL")
	}
	conf, err := tlsFor(u.Hostname(), w.TrustedCA, trust)
	if err != nil {
		return err
	}
	body := a.JSON()
	client := &http.Client{
		Timeout: WebhookTimeout,
		// No proxy of the environment, and no redirect: the secret and
		// the alert go to the address the admin typed, or nowhere.
		Transport: &http.Transport{TLSClientConfig: conf, Proxy: nil, ForceAttemptHTTP2: true,
			DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, TLSHandshakeTimeout: 10 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Roswell-VPN-Gateway")
	req.Header.Set("X-Roswell-Event", a.Event)
	if w.Secret != "" {
		mac := hmac.New(sha256.New, []byte(w.Secret))
		mac.Write(body)
		req.Header.Set("X-Roswell-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := client.Do(req)
	if err != nil {
		// Not the URL: its path can be the key of the webhook (Slack,
		// Teams), and the error goes to the log and the status (D386).
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the server answered %s", resp.Status)
	}
	return nil
}
