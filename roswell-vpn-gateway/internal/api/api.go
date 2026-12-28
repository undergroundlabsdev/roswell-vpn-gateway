// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package api is the API server (SPEC §9): authentication, the second
// factor, sessions and roles, in front of vgwd. It runs as its own
// unprivileged user and is the only process, besides root's command-line
// tool, that may talk to vgwd.
//
// It is reached over a Unix socket by the web server and by the
// command-line tool, never over the network. The API carries its version
// in the path (D21).
package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/filterrender"
	"roswell-vpn-gateway/internal/plain"
	"roswell-vpn-gateway/internal/totp"
)

// Session limits (SPEC §9).
const (
	IdleTimeout     = 15 * time.Minute
	AbsoluteTimeout = 8 * time.Hour
	Issuer          = "Roswell VPN Gateway"
	maxBody         = 1 << 20
)

// Backend is how the server asks vgwd.
type Backend func(control.Request) (*control.Response, error)

type session struct {
	name, role string
	// asked is the name that was typed, for an admin outside the gateway:
	// the account may have another of the same person's (D361).
	asked         string
	created, seen time.Time
	// source: who knows the admin, when it is not the gateway (D279);
	// checked is when that was last asked whether it still does (D280).
	// answered is when the directory last said so, and unasked that it could
	// not be asked since; gives is the role the settings give now for what a
	// RADIUS or TACACS+ server said at the login (D363).
	source       string
	checked      time.Time
	answered     time.Time
	unasked      bool
	gives        func(control.AdminAuth) (role string, on bool)
	enrolling    bool // password proved, second factor being set up
	awaitingCode bool // password proved, code not yet given
	// secret is the second factor this login was given to set up: the code
	// confirms that one and no other (D363).
	secret []byte
	// task names the session in TACACS+ accounting once its login is
	// complete (D299); empty before.
	task string
	// gateway is the member of the cluster whose values this session
	// edits; empty for the gateway the session is on (guarded by Server.mu).
	gateway string
	// from is the address the login came from, for the log; limitKey is
	// what its failures are counted under (D296).
	from, limitKey string
}

// Server holds the accounts and the sessions.
type Server struct {
	Accounts *accounts.Store
	Backend  Backend
	// Dir is where the gateway keeps what is its own beside the accounts:
	// the notice and the pictures of the login page.
	Dir string
	// WebUID is the user the web server runs as; LocalUID is root on the
	// gateway itself. Nobody else is answered.
	WebUID uint32
	Now    func() time.Time

	// Directory asks a directory about an admin (D279); nil: over LDAP.
	Directory Directory
	// RADIUS asks a RADIUS server (D281); nil: over the network.
	RADIUS RADIUS
	// TACACS asks a TACACS+ server (D299), and Accounting gives it a
	// record; nil: over the network.
	TACACS     TACACS
	Accounting Accounting

	// externalMu: one login of an admin outside the gateway finds or makes
	// its account at a time (D361).
	externalMu sync.Mutex
	// changeMu: one change of the candidate at a time (D363).
	changeMu sync.Mutex

	mu       sync.Mutex
	sessions map[string]*session
	// down: the servers outside the gateway, by source, that could not be
	// asked when they last were (D361).
	down map[string]bool
	// loginsReady: vgwd has put the accounts and their keys in force for
	// SSH (D362); syncNow wakes the exchange with it.
	loginsReady bool
	// keysUnread: why sshd takes none of the gateway's keys, as vgwd said
	// last (D366).
	keysUnread string
	clustered  bool // as vgwd said last
	// adoptLater: why the keys of a home directory could not be stored yet,
	// by account (D364).
	adoptLater map[string]string
	syncOnce   sync.Once
	syncNow    chan struct{}
	// The limits of a login that are not an account's (D296).
	limitsOnce sync.Once
	lim        *loginLimits
	acct       accounting
}

type ctxKey struct{}

// WithPeer stores the calling process's user in a connection's context.
func WithPeer(ctx context.Context, uid uint32) context.Context {
	return context.WithValue(ctx, ctxKey{}, uid)
}

func peer(r *http.Request) (uint32, bool) {
	uid, ok := r.Context().Value(ctxKey{}).(uint32)
	return uid, ok
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, message string) {
	reply(w, status, map[string]string{"error": code, "message": message})
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "the gateway did not understand the request")
		return false
	}
	return true
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api", s.versions)
	mux.HandleFunc("POST /api/v1/login", s.login)
	mux.HandleFunc("GET /api/v1/login-page", s.loginPageGet)
	mux.HandleFunc("GET /api/v1/login-page/image/{which}", s.loginImageGet)
	mux.HandleFunc("PUT /api/v1/login-page/notice", s.auth(s.loginNoticePut))
	mux.HandleFunc("GET /api/v1/login-page/notice", s.auth(s.loginNoticeGet))
	mux.HandleFunc("PUT /api/v1/login-page/image/{which}", s.auth(s.loginImagePut))
	mux.HandleFunc("DELETE /api/v1/login-page/image/{which}", s.auth(s.loginImageDelete))
	mux.HandleFunc("POST /api/v1/login/code", s.loginCode)
	mux.HandleFunc("POST /api/v1/login/enrol", s.loginEnrol)
	mux.HandleFunc("POST /api/v1/logout", s.logout)
	mux.HandleFunc("GET /api/v1/session", s.auth(s.sessionInfo))
	mux.HandleFunc("PUT /api/v1/session/theme", s.auth(s.sessionTheme))
	mux.HandleFunc("GET /api/v1/status", s.auth(s.status))
	mux.HandleFunc("GET /api/v1/overview", s.auth(s.overview))
	mux.HandleFunc("GET /api/v1/config/{which}", s.auth(s.configGet))
	mux.HandleFunc("PUT /api/v1/config/candidate", s.auth(s.configPut))
	mux.HandleFunc("POST /api/v1/config/{action}", s.auth(s.configAct))
	mux.HandleFunc("GET /api/v1/filter", s.auth(s.filterGet))
	mux.HandleFunc("GET /api/v1/routes", s.auth(s.routesGet))
	mux.HandleFunc("GET /api/v1/bgp-routes", s.auth(s.bgpRoutesGet))
	mux.HandleFunc("GET /api/v1/bgp-status", s.auth(s.bgpStatusGet))
	mux.HandleFunc("GET /api/v1/bgp-detail", s.auth(s.bgpDetailGet))
	mux.HandleFunc("POST /api/v1/bgp-clear", s.auth(s.bgpClearPost))
	mux.HandleFunc("GET /api/v1/ospf-status", s.auth(s.ospfStatusGet))
	mux.HandleFunc("POST /api/v1/bundle/{what}", s.auth(s.bundlePost))
	mux.HandleFunc("GET /api/v1/cluster-addresses", s.auth(s.clusterAddrGet))
	mux.HandleFunc("PUT /api/v1/cluster-addresses", s.auth(s.clusterAddrPut))
	mux.HandleFunc("POST /api/v1/cluster-addresses/release", s.auth(s.clusterAddrRelease))
	mux.HandleFunc("GET /api/v1/lldp", s.auth(s.lldpGet))
	mux.HandleFunc("POST /api/v1/troubleshooting/{tool}", s.auth(s.diagPost))
	mux.HandleFunc("PUT /api/v1/lldp", s.auth(s.lldpPut))
	mux.HandleFunc("GET /api/v1/snmp", s.auth(s.snmpGet))
	mux.HandleFunc("GET /api/v1/syslog", s.auth(s.syslogGet))
	mux.HandleFunc("GET /api/v1/backups", s.auth(s.backupsGet))
	mux.HandleFunc("PUT /api/v1/backups", s.auth(s.backupsPut))
	mux.HandleFunc("POST /api/v1/backups/{action}", s.auth(s.backupsAct))
	mux.HandleFunc("GET /api/v1/updates", s.auth(s.updatesGet))
	mux.HandleFunc("PUT /api/v1/updates", s.auth(s.updatesPut))
	mux.HandleFunc("POST /api/v1/updates/{action}", s.auth(s.updatesAct))
	mux.HandleFunc("POST /api/v1/system/power", s.auth(s.powerPost))
	mux.HandleFunc("PUT /api/v1/syslog", s.auth(s.syslogPut))
	mux.HandleFunc("GET /api/v1/alerts", s.auth(s.alertsGet))
	mux.HandleFunc("PUT /api/v1/alerts", s.auth(s.alertsPut))
	mux.HandleFunc("POST /api/v1/alerts/test", s.auth(s.alertsTest))
	mux.HandleFunc("GET /api/v1/web-certificates", s.auth(s.webCertsGet))
	mux.HandleFunc("PUT /api/v1/web-certificates", s.auth(s.webCertsPut))
	mux.HandleFunc("PUT /api/v1/snmp", s.auth(s.snmpPut))
	mux.HandleFunc("PUT /api/v1/snmp/users/{name}", s.auth(s.snmpUserPut))
	mux.HandleFunc("DELETE /api/v1/snmp/users/{name}", s.auth(s.snmpUserDelete))
	mux.HandleFunc("GET /api/v1/mismatch", s.auth(s.mismatchGet))
	mux.HandleFunc("POST /api/v1/mismatch", s.auth(s.mismatchPost))
	mux.HandleFunc("PUT /api/v1/management", s.auth(s.managementPut))
	mux.HandleFunc("GET /api/v1/system", s.auth(s.systemGet))
	mux.HandleFunc("PUT /api/v1/system", s.auth(s.systemPut))
	mux.HandleFunc("PUT /api/v1/system/interfaces", s.auth(s.systemPorts))
	mux.HandleFunc("GET /api/v1/ports", s.auth(s.portsGet))
	mux.HandleFunc("POST /api/v1/labels", s.auth(s.labelSet))
	mux.HandleFunc("POST /api/v1/vlans", s.auth(s.vlanAdd))
	mux.HandleFunc("DELETE /api/v1/vlans/{device}", s.auth(s.vlanDelete))
	mux.HandleFunc("GET /api/v1/vpn", s.auth(s.vpnGet))
	mux.HandleFunc("PUT /api/v1/vpn/{name}", s.auth(s.vpnPut))
	mux.HandleFunc("DELETE /api/v1/vpn/{name}", s.auth(s.vpnDelete))
	mux.HandleFunc("PUT /api/v1/tunnel-interfaces/{id}", s.auth(s.tunnelPut))
	mux.HandleFunc("DELETE /api/v1/tunnel-interfaces/{id}", s.auth(s.tunnelDelete))
	mux.HandleFunc("GET /api/v1/network", s.auth(s.networkGet))
	mux.HandleFunc("PUT /api/v1/interfaces/{label}", s.auth(s.ifacePut))
	mux.HandleFunc("DELETE /api/v1/interfaces/{label}", s.auth(s.ifaceDelete))
	mux.HandleFunc("PUT /api/v1/virtual-routers/{name}", s.auth(s.vrPut))
	mux.HandleFunc("DELETE /api/v1/virtual-routers/{name}", s.auth(s.vrDelete))
	mux.HandleFunc("POST /api/v1/virtual-routers/{name}/copy-routing", s.auth(s.vrCopyRouting))
	mux.HandleFunc("PUT /api/v1/loopbacks/{id}", s.auth(s.loopPut))
	mux.HandleFunc("DELETE /api/v1/loopbacks/{id}", s.auth(s.loopDelete))
	mux.HandleFunc("PUT /api/v1/prefix-lists/{name}", s.auth(s.prefixListPut))
	mux.HandleFunc("DELETE /api/v1/prefix-lists/{name}", s.auth(s.prefixListDelete))
	mux.HandleFunc("PUT /api/v1/route-maps/{name}", s.auth(s.routeMapPut))
	mux.HandleFunc("PUT /api/v1/bgp-peer-profiles/{name}", s.auth(s.peerProfilePut))
	mux.HandleFunc("DELETE /api/v1/bgp-peer-profiles/{name}", s.auth(s.peerProfileDelete))
	mux.HandleFunc("PUT /api/v1/bfd-profiles/{name}", s.auth(s.bfdProfilePut))
	mux.HandleFunc("DELETE /api/v1/bfd-profiles/{name}", s.auth(s.bfdProfileDelete))
	mux.HandleFunc("DELETE /api/v1/route-maps/{name}", s.auth(s.routeMapDelete))
	mux.HandleFunc("PUT /api/v1/as-path-lists/{name}", s.auth(s.asPathListPut))
	mux.HandleFunc("DELETE /api/v1/as-path-lists/{name}", s.auth(s.asPathListDelete))
	mux.HandleFunc("PUT /api/v1/community-lists/{name}", s.auth(s.communityListPut))
	mux.HandleFunc("DELETE /api/v1/community-lists/{name}", s.auth(s.communityListDelete))
	mux.HandleFunc("POST /api/v1/session/gateway", s.auth(s.sessionGateway))
	mux.HandleFunc("GET /api/v1/cluster", s.auth(s.clusterGet))
	mux.HandleFunc("POST /api/v1/cluster", s.auth(s.clusterPost))
	mux.HandleFunc("GET /api/v1/objects", s.auth(s.objectsGet))
	mux.HandleFunc("PUT /api/v1/addresses/{name}", s.auth(s.addressPut))
	mux.HandleFunc("DELETE /api/v1/addresses/{name}", s.auth(s.addressDelete))
	mux.HandleFunc("PUT /api/v1/tags/{name}", s.auth(s.tagPut))
	mux.HandleFunc("DELETE /api/v1/tags/{name}", s.auth(s.tagDelete))
	mux.HandleFunc("GET /api/v1/authentication/ldap", s.auth(s.ldapGet))
	mux.HandleFunc("PUT /api/v1/authentication/ldap", s.auth(s.ldapPut))
	mux.HandleFunc("POST /api/v1/authentication/ldap/test", s.auth(s.ldapTest))
	mux.HandleFunc("GET /api/v1/authentication/radius", s.auth(s.radiusGet))
	mux.HandleFunc("PUT /api/v1/authentication/radius", s.auth(s.radiusPut))
	mux.HandleFunc("POST /api/v1/authentication/radius/test", s.auth(s.radiusTest))
	mux.HandleFunc("GET /api/v1/authentication/tacacs", s.auth(s.tacacsGet))
	mux.HandleFunc("PUT /api/v1/authentication/tacacs", s.auth(s.tacacsPut))
	mux.HandleFunc("POST /api/v1/authentication/tacacs/test", s.auth(s.tacacsTest))
	mux.HandleFunc("GET /api/v1/profiles", s.auth(s.profilesGet))
	mux.HandleFunc("PUT /api/v1/ike-profiles/{name}", s.auth(s.ikeProfilePut))
	mux.HandleFunc("DELETE /api/v1/ike-profiles/{name}", s.auth(s.profileDelete("ike")))
	mux.HandleFunc("PUT /api/v1/ipsec-profiles/{name}", s.auth(s.ipsecProfilePut))
	mux.HandleFunc("DELETE /api/v1/ipsec-profiles/{name}", s.auth(s.profileDelete("ipsec")))
	mux.HandleFunc("GET /api/v1/pki", s.auth(s.pkiGet))
	mux.HandleFunc("POST /api/v1/pki", s.auth(s.pkiPost))
	mux.HandleFunc("GET /api/v1/accounts", s.auth(s.accountsGet))
	mux.HandleFunc("POST /api/v1/accounts", s.auth(s.accountsPost))
	mux.HandleFunc("POST /api/v1/accounts/keys", s.auth(s.keysPost))
	mux.HandleFunc("POST /api/v1/password", s.auth(s.ownPassword))
	mux.HandleFunc("POST /local/v1/accounts", s.localAccounts)
	mux.HandleFunc("POST /local/v1/ssh", s.sshLogin)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only the web server and root on this gateway are answered.
		uid, ok := peer(r)
		if !ok || (uid != 0 && uid != s.WebUID) {
			fail(w, http.StatusForbidden, "forbidden", "this process cannot use the API")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) versions(w http.ResponseWriter, _ *http.Request) {
	reply(w, http.StatusOK, map[string]any{"versions": []map[string]string{{"version": "v1", "state": "current"}}})
}

// rotate gives a session a new token and ends the old one (D293): the
// token a login had before its second factor is not the token of the
// session after it.
func (s *Server) rotate(old string) (string, error) {
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[old]
	if sess == nil {
		return "", errors.New("the session ended")
	}
	delete(s.sessions, old)
	s.sessions[tok] = sess
	return tok, nil
}

func (s *Server) put(sess *session) (string, error) {
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions == nil {
		s.sessions = map[string]*session{}
	}
	// Sessions that ran out are dropped whenever one is added.
	now := s.now()
	for k, v := range s.sessions {
		if now.Sub(v.seen) > IdleTimeout || now.Sub(v.created) > AbsoluteTimeout {
			delete(s.sessions, k)
			s.ended(v)
		}
	}
	s.sessions[tok] = sess
	return tok, nil
}

// find returns the session of a request's token, if it is still valid, and
// counts the request as activity.
func (s *Server) find(r *http.Request) (*session, string) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return nil, ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[tok]
	if sess == nil {
		return nil, ""
	}
	now := s.now()
	if now.Sub(sess.seen) > IdleTimeout || now.Sub(sess.created) > AbsoluteTimeout {
		delete(s.sessions, tok)
		s.ended(sess)
		return nil, ""
	}
	sess.seen = now
	return sess, tok
}

type loginReply struct {
	Token string `json:"token"`
	Name  string `json:"name,omitempty"`
	Role  string `json:"role,omitempty"`
	// Next says what the login still needs: "" (done), "code" or "enrol".
	Next   string `json:"next,omitempty"`
	Secret string `json:"secret,omitempty"` // enrol: for the authenticator app
	URI    string `json:"uri,omitempty"`
}

// fromAddr is the address of the admin's browser as the web server says
// it, for the log: an address, or "?" for anything that is not one.
func fromAddr(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return "?"
}

// audit writes a line of the audit record (D319): who, from where, what.
// The journal keeps it; remote syslog sends it on; the Logs page shows it.
func audit(who, from, format string, a ...any) {
	if len(who) > maxWho {
		who = who[:maxWho] + " [cut]"
	}
	log.Printf("audit: %s from %s: %s", oneLine(who), oneLine(from), oneLine(fmt.Sprintf(format, a...)))
}

// maxWho is how much of a name the log takes: more than any account can
// have (a directory's name, with its domain, 193 characters). What was
// typed at the login page is logged before anybody is known (D359).
const maxWho = 200

// oneLine keeps a value from the outside on one line of the log.
func oneLine(s string) string {
	return plain.Line(s)
}

// accountChange says in words what was done to an account, for the log.
func accountChange(op, role string) string {
	switch op {
	case "create":
		return "created, role " + role
	case "password":
		return "a new password was set"
	case "role":
		return "role changed to " + role
	case "reset-mfa":
		return "the second factor was removed"
	case "delete":
		return "deleted"
	case "allow":
		return "allowed for an admin outside the gateway, whose next login sets a second factor up"
	}
	return op
}

// loginFailed is the one answer to a login that failed (D293).
const loginFailed = "the name, password or code is not correct. Or, after too many failed logins, the gateway refuses logins to this account from your address for some time"

// outsideDown is added to that answer while a server outside the gateway
// cannot be asked, whatever name was typed (D361).
const outsideDown = "The gateway cannot reach %s now. The accounts of the gateway can still log in"

// refusalStep: a refused login is answered at a whole step after it came.
// Tests take none.
var refusalStep = 250 * time.Millisecond

// loginError answers a login that did not succeed. One that was refused
// unchecked gets the answer a wrong password gets, so that nobody can learn
// from it which names have an account; the message says that this may be
// the reason.
func loginError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, accounts.ErrLogin), errors.Is(err, accounts.ErrLocked):
		fail(w, http.StatusUnauthorized, "login_failed", loginFailed)
	default:
		fail(w, http.StatusInternalServerError, "error", "the login could not be checked")
	}
}

// login checks the password. A session then exists that can do nothing but
// give the code, or set a second factor up if the account has none.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name, Password, From string
		// Crowded: the IPv6 network the address is in sends more logins than
		// the web server lets through, which does not know who logs in from
		// where. Those who did lately are told apart here (D364).
		Crowded bool
	}
	if !read(w, r, &req) {
		return
	}
	from := fromAddr(req.From)
	key := s.sourceKey(r, from)
	if req.Crowded && key != "" && !s.Accounts.KnownSource(key) {
		fail(w, http.StatusTooManyRequests, "too_many", "too many logins came from that network. Wait one minute and try again")
		return
	}
	// Counted as a failure of the address before anything is checked, and
	// taken back when it was none (D363).
	notFailed, ok := s.sourceTry(key)
	if !ok {
		audit(req.Name, from, "login refused: too many failed logins from there")
		loginError(w, accounts.ErrLocked)
		return
	}
	// A refused login gets one answer after one time, whoever the name is:
	// an account of the gateway's own, somebody outside, locked, or nobody
	// (D361). Each costs one password hash here and one question to the
	// servers outside, when there are any, whether they answer or not.
	began := time.Now()
	refuse := func(a control.AdminAuth, hashed, asked bool) {
		if !asked && key != "" {
			s.askOutside(a, nobody, noPassword(), from)
		}
		if !hashed {
			done, ok := s.hashTurn(w, key)
			if !ok {
				return
			}
			s.Accounts.Spend(req.Password)
			done()
		}
		// What is left, a write more or less, goes under in the step.
		if over := time.Since(began) % refusalStep; over > 0 {
			time.Sleep(refusalStep - over)
		}
		msg := loginFailed
		if down := s.downNow(a); down != "" {
			msg += ". " + fmt.Sprintf(outsideDown, down)
		}
		fail(w, http.StatusUnauthorized, "login_failed", msg)
	}
	outside := func() control.AdminAuth {
		a, derr := s.adminAuth("running")
		if derr != nil {
			log.Printf("login: where admins are known beside the gateway could not be read: %v", derr)
			return control.AdminAuth{}
		}
		return a
	}
	// An account of the gateway's own comes first, always (D279): only a
	// name that has none is asked of a directory, when one is set up.
	var had *accounts.Account
	asked := strings.ToLower(strings.TrimSpace(req.Name))
	if a, gerr := s.Accounts.Get(asked); gerr == nil {
		had = &a
	} else if a, gerr := s.Accounts.Get(s.Accounts.LoggedInAs(asked)); gerr == nil {
		had = &a // a directory's admin, by the name the entry has there now (D364)
	}
	var a control.AdminAuth
	own := had != nil && had.Source == ""
	if !own {
		if a = outside(); a.LDAP != nil || a.RADIUS != nil || a.TACACS != nil {
			s.loginExternal(w, a, req.Name, req.Password, had, from, key, notFailed, func(asked bool) { refuse(a, false, asked) })
			return
		}
	}
	done, ok := s.hashTurn(w, key)
	if !ok {
		notFailed()
		return
	}
	acct, err := s.Accounts.CheckPasswordOf(req.Name, req.Password, key)
	done()
	if err != nil {
		// The audit trail of SPEC §9: every login, refused or not.
		why := "wrong name or password"
		if errors.Is(err, accounts.ErrLocked) {
			why = "unchecked, " + err.Error()
		} else if own {
			why += s.closedNow(had.Name, key)
		}
		audit(req.Name, from, "login refused: %s", why)
		if !errors.Is(err, accounts.ErrLogin) && !errors.Is(err, accounts.ErrLocked) {
			loginError(w, err)
			return
		}
		if own {
			a = outside()
		}
		refuse(a, true, false)
		return
	}
	notFailed()
	audit(acct.Name, from, "login: password accepted")
	s.confirmConversion()
	now := s.now()
	sess := &session{name: acct.Name, role: acct.Role, created: now, seen: now, from: from, limitKey: key}
	out, err := s.secondStep(sess, acct)
	if err != nil {
		loginError(w, err)
		return
	}
	if out.Token, err = s.put(sess); err != nil {
		loginError(w, err)
		return
	}
	reply(w, http.StatusOK, out)
}

// closedNow says, for the log, what a failure that was just counted closed.
func (s *Server) closedNow(name, key string) string {
	if err := s.Accounts.Refused(name, key); err != nil {
		return "; from now on " + err.Error()
	}
	return ""
}

// confirmConversion tells vgwd that an admin's password was accepted: a
// login proves that the management network reaches the gateway, which a
// first conversion waits to hear (D305). vgwd keeps nothing else for it,
// and answers that nothing waits on a gateway converted long ago.
func (s *Server) confirmConversion() {
	if s.Backend == nil {
		return
	}
	resp, err := s.Backend(control.Request{Op: control.OpConfirm, Sub: control.ConfirmConversion})
	if err == nil && resp != nil && resp.OK && strings.HasPrefix(resp.Text, "Confirmed") {
		log.Print("the login confirmed the conversion of this gateway")
	}
}

// secondStep is what follows a proved password: the code, or the set-up
// of a second factor for an account that has none.
func (s *Server) secondStep(sess *session, acct accounts.Account) (loginReply, error) {
	out := loginReply{Next: "code", Name: acct.Name}
	if acct.MFA {
		sess.awaitingCode = true
		return out, nil
	}
	secret, err := s.Accounts.StartEnrolment(acct.Name)
	if err != nil {
		return out, err
	}
	sess.enrolling, sess.secret = true, secret
	out.Next, out.Secret, out.URI = "enrol", totp.Encode(secret), totp.URI(Issuer, acct.Name, secret)
	return out, nil
}

func (s *Server) loginCode(w http.ResponseWriter, r *http.Request) {
	var req struct{ Code string }
	if !read(w, r, &req) {
		return
	}
	sess, tok := s.find(r)
	if sess == nil || !sess.awaitingCode {
		fail(w, http.StatusUnauthorized, "login_failed", "first, log in with your name and password")
		return
	}
	s.takeUsedCodes()
	if err := s.Accounts.CheckCode(sess.name, req.Code, sess.limitKey); err != nil {
		s.sourceFailed(sess.limitKey)
		why := "wrong code" + s.closedNow(sess.name, sess.limitKey)
		if errors.Is(err, accounts.ErrLocked) {
			why = "the code was not checked, " + err.Error()
		}
		audit(sess.name, sess.from, "login refused: %s", why)
		loginError(w, err)
		return
	}
	s.accountsChanged() // the other member is told that the code is used (D363)
	audit(sess.name, sess.from, "login done, role %s", sess.role)
	s.mu.Lock()
	sess.awaitingCode = false
	s.mu.Unlock()
	tok, err := s.rotate(tok)
	if err != nil {
		loginError(w, err)
		return
	}
	s.loggedIn(sess)
	reply(w, http.StatusOK, loginReply{Token: tok, Name: sess.name, Role: sess.role})
}

func (s *Server) loginEnrol(w http.ResponseWriter, r *http.Request) {
	var req struct{ Code string }
	if !read(w, r, &req) {
		return
	}
	sess, tok := s.find(r)
	if sess == nil || !sess.enrolling {
		fail(w, http.StatusUnauthorized, "login_failed", "first, log in with your name and password")
		return
	}
	if err := s.Accounts.ConfirmEnrolment(sess.name, req.Code, sess.limitKey, sess.secret); err != nil {
		code, why := "code_wrong", "wrong code for the new second factor"+s.closedNow(sess.name, sess.limitKey)
		switch {
		case errors.Is(err, accounts.ErrEnrolCode):
			s.sourceFailed(sess.limitKey)
		case errors.Is(err, accounts.ErrLocked):
			code, why = "locked", "the code was not checked, "+err.Error()
		default:
			// This half login is over: the account has another second factor.
			code, why = "login_over", err.Error()
			s.drop(tok)
		}
		audit(sess.name, sess.from, "login refused: %s", why)
		fail(w, http.StatusUnauthorized, code, err.Error())
		return
	}
	s.accountsChanged()
	audit(sess.name, sess.from, "login done, a second factor was set up, role %s", sess.role)
	// Every other login of the account that stopped half way ends: the
	// second factor in force is none they were given.
	s.mu.Lock()
	sess.enrolling, sess.secret = false, nil
	for k, v := range s.sessions {
		if v.name == sess.name && v != sess && (v.enrolling || v.awaitingCode) {
			delete(s.sessions, k)
			s.ended(v)
		}
	}
	s.mu.Unlock()
	tok, err := s.rotate(tok)
	if err != nil {
		loginError(w, err)
		return
	}
	s.loggedIn(sess)
	reply(w, http.StatusOK, loginReply{Token: tok, Name: sess.name, Role: sess.role})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if sess, tok := s.find(r); tok != "" {
		s.mu.Lock()
		delete(s.sessions, tok)
		s.ended(sess)
		s.mu.Unlock()
		audit(sess.name, sess.from, "logout")
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

type authed func(http.ResponseWriter, *http.Request, *session)

// auth lets a request through only with a session that has passed both
// factors.
func (s *Server) auth(h authed) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, _ := s.find(r)
		if sess != nil {
			// The flags change under the lock (the second factor given).
			s.mu.Lock()
			halfway := sess.awaitingCode || sess.enrolling
			s.mu.Unlock()
			if halfway {
				sess = nil
			}
		}
		if sess == nil {
			fail(w, http.StatusUnauthorized, "not_logged_in", "log in first")
			return
		}
		// A change reads the candidate and writes it back: two at the same
		// moment, such as a button pressed twice, take turns (D363).
		if r.Method == http.MethodPut || r.Method == http.MethodDelete {
			s.changeMu.Lock()
			defer s.changeMu.Unlock()
		}
		h(w, r, sess)
	}
}

func (s *Server) sessionInfo(w http.ResponseWriter, _ *http.Request, sess *session) {
	reply(w, http.StatusOK, map[string]string{"name": sess.name, "role": sess.role, "theme": s.Accounts.Theme(sess.name), "source": sess.source})
}

// sessionTheme stores the colour theme of the admin who is logged in.
func (s *Server) sessionTheme(w http.ResponseWriter, r *http.Request, sess *session) {
	var req struct {
		Theme string `json:"theme"`
	}
	if !read(w, r, &req) {
		return
	}
	if err := s.Accounts.SetTheme(sess.name, req.Theme); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) ask(w http.ResponseWriter, req control.Request) *control.Response {
	resp, err := s.Backend(req)
	if err != nil {
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
		return nil
	}
	if resp.Changed {
		changed(w, resp)
		return nil
	}
	if resp.Error != "" {
		fail(w, http.StatusBadGateway, "backend", resp.Error)
		return nil
	}
	return resp
}

// changed answers a change that was made from a candidate somebody has
// changed since (D363), with the revision it has now.
func changed(w http.ResponseWriter, resp *control.Response) {
	reply(w, http.StatusConflict, map[string]any{"error": "changed", "message": resp.Error, "revision": resp.CandidateRevision})
}

// status is readable by every role except the auditor, who sees logs only.
func (s *Server) status(w http.ResponseWriter, _ *http.Request, sess *session) {
	if sess.role == accounts.RoleAuditor {
		fail(w, http.StatusForbidden, "forbidden", "this role cannot see the status")
		return
	}
	// In a cluster the session's Gateway choice decides whose status this
	// is: the other member's is asked for over the cluster channel now, and
	// kept nowhere (SPEC §8.2, D173).
	var remote *control.MemberStatus
	if ov, err := s.Backend(control.Request{Op: control.OpOverview}); err == nil && ov.Overview != nil {
		if other := s.editing(sess, ov.Overview.Members); other != nil {
			resp := s.ask(w, control.Request{Op: control.OpStatus, Which: control.WhichPeer})
			if resp == nil {
				return
			}
			if remote = resp.Member; remote == nil {
				fail(w, http.StatusBadGateway, "backend", "the other member gave no status")
				return
			}
		}
	}
	var ports, vpn *control.Response
	if remote != nil {
		ports, vpn = &control.Response{Ports: remote.Ports}, &remote.Status
	} else {
		if ports = s.ask(w, control.Request{Op: control.OpPorts}); ports == nil {
			return
		}
		if vpn = s.ask(w, control.Request{Op: control.OpStatus}); vpn == nil {
			return
		}
	}
	tunnels, list := vpn.Tunnels, ports.Ports
	if tunnels == nil {
		tunnels = []control.Tunnel{}
	}
	if list == nil {
		list = []control.Port{}
	}
	ospf := vpn.OSPF
	if ospf == nil {
		ospf = []control.OSPFNeighbor{}
	}
	bgp := vpn.BGP
	if bgp == nil {
		bgp = []control.Neighbor{}
	}
	bfd := vpn.BFD
	if bfd == nil {
		bfd = []control.BFDPeer{}
	}
	for i := range bfd {
		if bfd[i].For == nil {
			bfd[i].For = []string{}
		}
	}
	out := map[string]any{"ports": ports.Text, "vpn": vpn.Text, "pending": vpn.Pending,
		"tunnels": tunnels, "port_list": list, "bgp": bgp, "ospf": ospf, "bfd": bfd}
	if remote != nil {
		out["remote"], out["gateway"], out["age"] = true, remote.Name, remote.Age
	}
	reply(w, http.StatusOK, out)
}

// localAccounts manages accounts for root on the gateway's own console:
// how the first account is made, and the way back in when every admin is
// locked out. It is not reachable through the web server.
func (s *Server) localAccounts(w http.ResponseWriter, r *http.Request) {
	if uid, _ := peer(r); uid != 0 {
		fail(w, http.StatusForbidden, "forbidden", "only root on the gateway can do this")
		return
	}
	var req struct {
		Op, Name, Role, Password string
		Key                      string
		KeyName                  string `json:"key_name"`
		Fingerprint              string
	}
	if !read(w, r, &req) {
		return
	}
	var err error
	switch req.Op {
	case "list":
		list, lerr := s.Accounts.List()
		if lerr != nil {
			fail(w, http.StatusInternalServerError, "error", lerr.Error())
			return
		}
		out := []accountRow{}
		for _, a := range list {
			out = append(out, s.accountRow(a))
		}
		s.mu.Lock()
		ready, unread := s.loginsReady, s.keysUnread
		s.mu.Unlock()
		reply(w, http.StatusOK, map[string]any{"accounts": out, "ssh_ready": ready, "ssh_problem": unread})
		return
	case "key-add", "key-delete":
		if err := s.changeKeys("root", "the gateway", strings.TrimPrefix(req.Op, "key-"), req.Name, req.Key, req.KeyName, req.Fingerprint); err != nil {
			fail(w, http.StatusBadRequest, "refused", err.Error())
			return
		}
		s.mu.Lock()
		unread := s.keysUnread
		s.mu.Unlock()
		reply(w, http.StatusOK, map[string]any{"ok": true, "ssh_problem": unread})
		return
	case "create":
		err = s.Accounts.Create(req.Name, req.Role, req.Password)
	case "password":
		err = s.Accounts.SetPassword(req.Name, req.Password)
	case "role":
		// "vgw admin role" (D392): before, only the web interface could.
		err = s.Accounts.SetRole(req.Name, req.Role)
	case "reset-mfa":
		err = s.Accounts.ResetMFA(req.Name)
	case "delete":
		err = s.Accounts.Delete(req.Name)
	case "allow":
		err = s.allow(req.Name)
	default:
		fail(w, http.StatusBadRequest, "bad_request", "unknown operation")
		return
	}
	if err != nil {
		fail(w, http.StatusBadRequest, "refused", err.Error())
		return
	}
	audit("root", "the gateway", "account %s: %s", req.Name, accountChange(req.Op, req.Role))
	s.accountsChanged()
	// A changed account ends its sessions.
	if req.Op != "create" && req.Op != "allow" {
		s.mu.Lock()
		for k, v := range s.sessions {
			if v.name == req.Name {
				delete(s.sessions, k)
				s.ended(v)
			}
		}
		s.mu.Unlock()
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// ConnContext is for http.Server: it records who is at the other end of
// each connection.
func ConnContext(peerUID func(net.Conn) (uint32, error)) func(context.Context, net.Conn) context.Context {
	return func(ctx context.Context, c net.Conn) context.Context {
		if uid, err := peerUID(c); err == nil {
			return WithPeer(ctx, uid)
		}
		return ctx
	}
}

// What each role may do (SPEC §9). The auditor sees logs only; the
// operator and the read-only role see the configuration and the status;
// configuring and committing need admin or superuser.
func canRead(role string) bool { return role != accounts.RoleAuditor }

// canOperate: acting on what runs without configuring (the operator and above).
func canOperate(role string) bool {
	return role == accounts.RoleSuperuser || role == accounts.RoleAdmin || role == accounts.RoleOperator
}
func canWrite(role string) bool {
	return role == accounts.RoleSuperuser || role == accounts.RoleAdmin
}

func (s *Server) need(w http.ResponseWriter, sess *session, ok func(string) bool) bool {
	if !ok(sess.role) {
		fail(w, http.StatusForbidden, "forbidden", "the role "+sess.role+" cannot do this")
		return false
	}
	return true
}

// load asks vgwd for a configuration and parses it.
//
// The configuration is read as one gateway's view of the file: the one the
// session is on, or, in a cluster, the other member when the session chose
// to edit that one's values. A change made in a view goes back into the
// file as a change to the common part and to that gateway's section.
func (s *Server) load(w http.ResponseWriter, sess *session, which string) (*config.Config, bool, bool) {
	resp := s.ask(w, control.Request{Op: control.OpShow, Which: which})
	if resp == nil {
		return nil, false, false
	}
	gw, name := resp.Gateway, resp.GatewayName
	if m := s.editing(sess, resp.Members); m != nil {
		gw, name = m.UUID, m.Name
	}
	c, err := config.ParseFor([]byte(resp.Text), gw, name)
	if err != nil {
		fail(w, http.StatusInternalServerError, "error", "the stored configuration cannot be read")
		return nil, false, false
	}
	c.Base = resp.CandidateRevision
	return c, resp.Pending, true
}

// configGet returns the running or the candidate configuration as text,
// with every pre-shared key replaced by a placeholder, and, below superuser,
// without where admins are known and what gives them their roles (D363).
func (s *Server) configGet(w http.ResponseWriter, r *http.Request, sess *session) {
	which := r.PathValue("which")
	if which != "running" && which != "candidate" && which != "revisions" && which != "revision" {
		fail(w, http.StatusNotFound, "not_found", "there is a running configuration, a candidate configuration and the revisions before them")
		return
	}
	if !s.need(w, sess, canRead) {
		return
	}
	switch which {
	case "revisions":
		// The history (D318): who made each kept revision running, and when.
		resp := s.ask(w, control.Request{Op: control.OpShow, Which: which})
		if resp == nil {
			return
		}
		reply(w, http.StatusOK, map[string]any{"history": resp.History, "running": resp.Running, "pending": resp.Pending})
		return
	case "revision":
		resp := s.ask(w, control.Request{Op: control.OpShow, Which: which, Name: r.URL.Query().Get("id")})
		if resp == nil {
			return
		}
		gw, name := resp.Gateway, resp.GatewayName
		if m := s.editing(sess, resp.Members); m != nil {
			gw, name = m.UUID, m.Name
		}
		c, err := config.ParseFor([]byte(resp.Text), gw, name)
		if err != nil {
			// Kept by an earlier release in a form this one cannot read.
			fail(w, http.StatusUnprocessableEntity, "unreadable", "this revision cannot be read as a configuration of this release: "+err.Error())
			return
		}
		text, err := c.TextFor(isSuper(sess.role))
		if err != nil {
			fail(w, http.StatusInternalServerError, "error", err.Error())
			return
		}
		reply(w, http.StatusOK, map[string]any{"text": text})
		return
	}
	c, pending, ok := s.load(w, sess, which)
	if !ok {
		return
	}
	text, err := c.TextFor(isSuper(sess.role))
	if err != nil {
		fail(w, http.StatusInternalServerError, "error", err.Error())
		return
	}
	reply(w, http.StatusOK, map[string]any{"text": text, "pending": pending, "revision": c.Base})
}

// configPut replaces the candidate. Keys left as the placeholder keep
// their present value.
func (s *Server) configPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	// Password: the account's, again, when the text changes where the
	// scheduled backups go (D361).
	var req struct{ Text, Password string }
	if !read(w, r, &req) {
		return
	}
	cand, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	// The text is read as this gateway's view, like the candidate itself.
	err := config.Syntax([]byte(req.Text))
	var c *config.Config
	if err == nil {
		c, err = config.ParseFor([]byte(req.Text), cand.Gateway(), cand.GatewayName())
	}
	if err != nil {
		reply(w, http.StatusOK, map[string]any{"saved": false, "problems": []string{"the configuration cannot be read: " + err.Error()}})
		return
	}
	run, _, ok := s.load(w, sess, "running")
	if !ok {
		return
	}
	// A whole text replaces everything: the candidate must be the one the
	// text was made from, whoever changed it since (D363).
	c.Base = cand.Base
	if n := seen(r); n != 0 && n != cand.Base {
		changed(w, &control.Response{CandidateRevision: cand.Base,
			Error: "the configuration changed after this text was made from it. Thus nothing was saved. Look at the configuration as it is now, and then save again"})
		return
	}
	refused := func(problems []string) bool {
		if len(problems) > 0 {
			reply(w, http.StatusOK, map[string]any{"saved": false, "problems": problems})
		}
		return len(problems) > 0
	}
	// What was typed is looked at before the stored secrets are put in: no
	// answer says whether one that is typed is the one that is stored
	// (D363).
	c.Typed = c.SecretTyped()
	if refused(c.SameTypedSecrets()) {
		return
	}
	// The pages for these are a superuser's; so is changing them here
	// (D293): an admin who could would make themselves a superuser.
	if !isSuper(sess.role) {
		parts := c.KeepSuperuserParts(cand)
		for i := range parts {
			parts[i] = "only a superuser can change " + parts[i]
		}
		if refused(parts) {
			return
		}
	} else if refused(c.ShortTypedSecrets()) {
		return
	}
	sealed := isSuper(sess.role) && c.Backups != nil && typed(c.Backups.Passphrase)
	if refused(c.RestoreSecrets(cand, run)) {
		return
	}
	if (sealed || !c.Backups.SameDestination(cand.Backups) && !c.Backups.SameDestination(run.Backups)) && !s.proven(w, sess, req.Password, "the text changes where the scheduled backups go, or their passphrase") {
		return
	}
	s.store(w, r, sess, c)
}

// configAct validates, commits or discards the candidate.
func (s *Server) configAct(w http.ResponseWriter, r *http.Request, sess *session) {
	op := map[string]string{"validate": control.OpValidate, "commit": control.OpCommit, "discard": control.OpDiscard,
		"confirm": control.OpConfirm, "load-revision": control.OpLoadRevision}[r.PathValue("action")]
	if op == "" {
		fail(w, http.StatusNotFound, "not_found", "unknown action")
		return
	}
	check := canWrite
	if op == control.OpValidate {
		check = canRead
	}
	if !s.need(w, sess, check) {
		return
	}
	// Who asks, for the history of the configuration (D318).
	req := control.Request{Op: op, By: sess.name, Role: sess.role}
	// What replaces the candidate is refused when somebody else changed it
	// since the page was made (D363).
	if op == control.OpDiscard || op == control.OpLoadRevision {
		req.Seen = seen(r)
	}
	if op == control.OpLoadRevision {
		var body struct {
			ID string `json:"id"`
			// Password: the account's, again, when the revision sends the
			// scheduled backups elsewhere (D361).
			Password string `json:"password"`
		}
		if !read(w, r, &body) {
			return
		}
		req.Name = body.ID
		rev := s.ask(w, control.Request{Op: control.OpShow, Which: "revision", Name: body.ID})
		if rev == nil {
			return
		}
		cand, _, ok := s.load(w, sess, "candidate")
		if !ok {
			return
		}
		req.Base = cand.Base
		old, err := config.ParseFor([]byte(rev.Text), cand.Gateway(), cand.GatewayName())
		if err != nil {
			reply(w, http.StatusOK, map[string]any{"ok": false, "message": "this revision cannot be read as a configuration of this release"})
			return
		}
		// Not a way around the superuser's parts (D293): an admin may
		// not load a revision that differs from the candidate in them.
		if !isSuper(sess.role) {
			if parts := old.SuperuserParts(cand); len(parts) > 0 {
				var problems []string
				for _, p := range parts {
					problems = append(problems, "only a superuser can change "+p)
				}
				reply(w, http.StatusOK, map[string]any{"ok": false, "message": "this revision has differences in settings that only a superuser can change", "problems": problems})
				return
			}
		} else if !old.Backups.SameDestination(cand.Backups) {
			run, _, ok := s.load(w, sess, "running")
			if !ok {
				return
			}
			if !old.Backups.SameDestination(run.Backups) && !s.proven(w, sess, body.Password, "this revision sends the scheduled backups to a different place, or seals them with a different passphrase") {
				return
			}
		}
	}
	if op == control.OpConfirm {
		// The web server says when the admin's connection began: only one
		// made after the commit shows that the gateway is still reachable.
		var body struct {
			ConnSince int64 `json:"conn_since"`
		}
		if !read(w, r, &body) {
			return
		}
		if body.ConnSince <= 0 {
			fail(w, http.StatusBadRequest, "bad_request", "a confirmation must give the time when its connection started")
			return
		}
		req.Since = body.ConnSince
	}
	resp, err := s.Backend(req)
	if err != nil {
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
		return
	}
	if resp.Changed {
		changed(w, resp)
		return
	}
	done := resp.Error == "" && len(resp.Problems) == 0
	out := map[string]any{"ok": done, "message": resp.Error,
		"problems": resp.Problems, "report": resp.Report, "confirm_seconds": resp.ConfirmSeconds}
	reply(w, http.StatusOK, out)
	if done && op != control.OpValidate {
		s.accountCommand(sess, r.PathValue("action"))
	}
}

func (s *Server) portsGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	resp := s.ask(w, control.Request{Op: control.OpPorts})
	if resp == nil {
		return
	}
	ports := resp.Ports
	if ports == nil {
		ports = []control.Port{}
	}
	waiting := resp.Waiting
	if waiting == nil {
		waiting = map[string]string{}
	}
	wv := resp.WaitingVLANs
	if wv == nil {
		wv = []string{}
	}
	reply(w, http.StatusOK, map[string]any{"ports": ports, "waiting": waiting, "waiting_vlans": wv})
}

// labelSet gives an interface its label, or clears it with an empty device.
func (s *Server) labelSet(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var req struct{ Label, Device string }
	if !read(w, r, &req) {
		return
	}
	resp, err := s.Backend(control.Request{By: sess.name, Role: sess.role, Op: control.OpLabel, Label: req.Label, Device: req.Device})
	if err != nil {
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
		return
	}
	if resp.Error != "" {
		fail(w, http.StatusBadRequest, "refused", resp.Error)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// vlanAdd makes a VLAN sub-interface on an Ethernet interface (D189).
func (s *Server) vlanAdd(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var req struct {
		Device string `json:"device"`
		VLAN   int    `json:"vlan"`
	}
	if !read(w, r, &req) {
		return
	}
	resp, err := s.Backend(control.Request{By: sess.name, Op: control.OpVLAN, Sub: "add", Device: req.Device, VLAN: req.VLAN})
	if err != nil {
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
		return
	}
	if resp.Error != "" {
		fail(w, http.StatusBadRequest, "refused", resp.Error)
		return
	}
	reply(w, http.StatusOK, map[string]any{"ok": true, "device": resp.Device})
}

// vlanDelete removes a VLAN sub-interface that carries no label.
func (s *Server) vlanDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	resp, err := s.Backend(control.Request{By: sess.name, Op: control.OpVLAN, Sub: "delete", Device: r.PathValue("device")})
	if err != nil {
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
		return
	}
	if resp.Error != "" {
		fail(w, http.StatusBadRequest, "refused", resp.Error)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// overview is what every page shows: whether changes wait to be committed,
// and how far the first set-up has come. Any role that reads may have it.
func (s *Server) overview(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !canRead(sess.role) {
		reply(w, http.StatusOK, control.Overview{})
		return
	}
	resp := s.ask(w, control.Request{Op: control.OpOverview})
	if resp == nil {
		return
	}
	if resp.Overview == nil {
		resp.Overview = &control.Overview{}
	}
	// In a cluster: whose values this session edits.
	out := struct {
		*control.Overview
		Editing string `json:"editing,omitempty"`
	}{Overview: resp.Overview}
	if len(resp.Overview.Members) > 0 {
		out.Editing = resp.Overview.Members[0].UUID
		if m := s.editing(sess, resp.Overview.Members); m != nil {
			out.Editing = m.UUID
		}
	}
	reply(w, http.StatusOK, out)
}

// editing returns the other member of the cluster when the session chose
// to edit that one's values, and nil when it edits this gateway's. A
// choice that no longer names a member is forgotten.
func (s *Server) editing(sess *session, members []control.Member) *control.Member {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess.gateway == "" {
		return nil
	}
	for i := range members {
		if members[i].UUID == sess.gateway && !members[i].Own {
			return &members[i]
		}
	}
	sess.gateway = ""
	return nil
}

// sessionGateway chooses whose values the session edits: a member of the
// cluster by its UUID. It changes nothing on any gateway.
func (s *Server) sessionGateway(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	var in struct {
		UUID string `json:"uuid"`
	}
	if !read(w, r, &in) {
		return
	}
	resp := s.ask(w, control.Request{Op: control.OpOverview})
	if resp == nil {
		return
	}
	if resp.Overview != nil {
		for _, m := range resp.Overview.Members {
			if m.UUID == in.UUID {
				s.mu.Lock()
				sess.gateway = m.UUID
				if m.Own {
					sess.gateway = ""
				}
				s.mu.Unlock()
				reply(w, http.StatusOK, map[string]string{"editing": m.UUID, "name": m.Name})
				return
			}
		}
	}
	fail(w, http.StatusNotFound, "not_found", "that is not a gateway of this cluster")
}

// filterGet returns the packet filter in force with its counters, and the
// admin networks of the candidate and of the running configuration.
// bgpRoutesGet returns the routes received from and sent to one BGP
// neighbor (?vr=VR-01&neighbor=169.254.1.2), as the routing daemon has them.
func (s *Server) bgpRoutesGet(w http.ResponseWriter, r *http.Request, sess *session) {
	if sess.role == accounts.RoleAuditor {
		fail(w, http.StatusForbidden, "forbidden", "this role cannot see the routing tables")
		return
	}
	resp, err := s.Backend(control.Request{Op: control.OpBGPRoutes, Name: r.URL.Query().Get("vr"), Neighbor: r.URL.Query().Get("neighbor")})
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		fail(w, http.StatusNotFound, "not_found", resp.Error)
	case resp.BGPRoutes == nil:
		fail(w, http.StatusBadGateway, "backend", "there is no answer about that neighbor")
	default:
		b := resp.BGPRoutes
		if b.Received == nil {
			b.Received = []control.BGPRoute{}
		}
		if b.Sent == nil {
			b.Sent = []control.BGPRoute{}
		}
		reply(w, http.StatusOK, b)
	}
}

// routesGet returns the routing tables as the routing daemon has them.
func (s *Server) routesGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	// As the status: every role except the auditor.
	if sess.role == accounts.RoleAuditor {
		fail(w, http.StatusForbidden, "forbidden", "this role cannot see the routing tables")
		return
	}
	resp := s.ask(w, control.Request{Op: control.OpRoutes})
	if resp == nil {
		return
	}
	routes := resp.Routes
	if routes == nil {
		routes = []control.Route{}
	}
	for i := range routes {
		if routes[i].NextHops == nil {
			routes[i].NextHops = []control.Hop{}
		}
	}
	reply(w, http.StatusOK, map[string]any{"routes": routes, "more": resp.RoutesMore})
}

func (s *Server) filterGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	cand, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	run, _, ok := s.load(w, sess, "running")
	if !ok {
		return
	}
	chains := []filterrender.Chain{}
	message := ""
	if resp, err := s.Backend(control.Request{Op: control.OpFilter}); err != nil {
		message = "the apply daemon of the gateway does not answer"
	} else if resp.Error != "" {
		message = resp.Error
	} else if resp.Filter != nil {
		chains = resp.Filter
	}
	reply(w, http.StatusOK, map[string]any{"admin_networks": list(cand.Management.AdminNetworks),
		"running_admin_networks": list(run.Management.AdminNetworks), "chains": chains, "message": message})
}

// managementPut sets the admin networks in the candidate.
func (s *Server) managementPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in struct {
		AdminNetworks []string `json:"admin_networks"`
	}
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	c.Management.AdminNetworks = nil
	for _, n := range in.AdminNetworks {
		if n = strings.TrimSpace(n); n != "" {
			c.Management.AdminNetworks = append(c.Management.AdminNetworks, n)
		}
	}
	s.store(w, r, sess, c)
}

// bgpStatusGet answers with BGP of one Virtual Router as it runs (D226):
// its peers and its whole table (?vr=VR-01), and with &neighbor= that
// neighbor in full with the routes exchanged with it.
func (s *Server) bgpStatusGet(w http.ResponseWriter, r *http.Request, sess *session) {
	if sess.role == accounts.RoleAuditor {
		fail(w, http.StatusForbidden, "forbidden", "this role cannot see the routing tables")
		return
	}
	resp, err := s.Backend(control.Request{Op: control.OpBGPStatus, Name: r.URL.Query().Get("vr"), Neighbor: r.URL.Query().Get("neighbor")})
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		fail(w, http.StatusNotFound, "not_found", resp.Error)
	case resp.BGPStatus == nil:
		fail(w, http.StatusBadGateway, "backend", "there is no answer about BGP")
	default:
		reply(w, http.StatusOK, resp.BGPStatus)
	}
}

// bgpDetailGet answers with the routing daemon's detail-routes report of
// one Virtual Router (?vr=VR-01), the defaults filled in (D256).
func (s *Server) bgpDetailGet(w http.ResponseWriter, r *http.Request, sess *session) {
	if sess.role == accounts.RoleAuditor {
		fail(w, http.StatusForbidden, "forbidden", "this role cannot see the routing tables")
		return
	}
	resp, err := s.Backend(control.Request{Op: control.OpBGPDetail, Name: r.URL.Query().Get("vr")})
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		fail(w, http.StatusNotFound, "not_found", resp.Error)
	case resp.BGPDetail == nil:
		fail(w, http.StatusBadGateway, "backend", "there is no answer about BGP")
	default:
		reply(w, http.StatusOK, resp.BGPDetail)
	}
}

// bgpClearPost acts on the session with one BGP neighbor, at once and not
// through the candidate (D228): {"vr", "neighbor", "what": in | out | session}.
func (s *Server) bgpClearPost(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in struct {
		VR       string `json:"vr"`
		Neighbor string `json:"neighbor"`
		What     string `json:"what"`
	}
	if !read(w, r, &in) {
		return
	}
	resp, err := s.Backend(control.Request{By: sess.name, Op: control.OpBGPClear, Name: in.VR, Neighbor: in.Neighbor, Sub: in.What})
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		fail(w, http.StatusConflict, "refused", resp.Error)
	default:
		reply(w, http.StatusOK, map[string]any{"done": true})
	}
}

// ospfStatusGet answers with OSPF of one Virtual Router as it runs (D232):
// neighbors, interfaces, routes and the link-state database (?vr=VR-01).
func (s *Server) ospfStatusGet(w http.ResponseWriter, r *http.Request, sess *session) {
	if sess.role == accounts.RoleAuditor {
		fail(w, http.StatusForbidden, "forbidden", "this role cannot see the routing tables")
		return
	}
	resp, err := s.Backend(control.Request{Op: control.OpOSPFStatus, Name: r.URL.Query().Get("vr")})
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		fail(w, http.StatusNotFound, "not_found", resp.Error)
	case resp.OSPFStatus == nil:
		fail(w, http.StatusBadGateway, "backend", "there is no answer about OSPF")
	default:
		reply(w, http.StatusOK, resp.OSPFStatus)
	}
}

// maxBundle bounds a gateway bundle that comes through the API.
const maxBundle = 8 << 20

// bundlePost is the gateway bundle through the API (D236, SPEC §8.10):
// export answers with the bundle, show says what one holds, import makes
// this machine its gateway. Only a superuser, and only with the password
// of the account typed again: a bundle holds every key and every account
// of the gateway, and an import replaces them, so a session alone is not
// enough for either.
func (s *Server) bundlePost(w http.ResponseWriter, r *http.Request, sess *session) {
	what := r.PathValue("what")
	if what != "export" && what != "show" && what != "import" {
		fail(w, http.StatusNotFound, "not_found", "this is not an action for a bundle")
		return
	}
	if sess.role != accounts.RoleSuperuser {
		fail(w, http.StatusForbidden, "forbidden", "only a superuser can export or import a gateway bundle")
		return
	}
	var in struct {
		Password   string `json:"password"`
		Passphrase string `json:"passphrase"`
		Data       []byte `json:"data"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBundle*4/3+4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "the gateway did not understand the request, or the bundle is larger than 8 MB")
		return
	}
	if !s.proven(w, sess, in.Password, "a gateway bundle contains every key and every account") {
		return
	}
	if what != "export" && len(in.Data) == 0 {
		fail(w, http.StatusBadRequest, "bad_request", "the request did not contain a bundle")
		return
	}
	resp, err := s.Backend(control.Request{By: sess.name, Op: control.OpBundle, Sub: what + "-data", Text: in.Passphrase, Data: in.Data})
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		reply(w, http.StatusConflict, map[string]any{"error": "refused", "message": resp.Error, "report": list(resp.Report), "problems": list(resp.Problems)})
	default:
		reply(w, http.StatusOK, map[string]any{"report": list(resp.Report), "data": resp.Data, "hostname": resp.Text})
	}
}

// mismatchGet says whether the configuration belongs to another gateway,
// and which gateways it holds that this one could be (SPEC §8.8, D237).
func (s *Server) mismatchGet(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	resp, err := s.Backend(control.Request{Op: control.OpMismatch})
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "" || resp.Mismatch == nil:
		fail(w, http.StatusBadGateway, "backend", "there is no answer about the gateways of the configuration")
	default:
		reply(w, http.StatusOK, resp.Mismatch)
	}
}

// mismatchPost makes this gateway the one of the configuration that is
// named: {"uuid": "..."}. A superuser only: it decides what this machine is.
func (s *Server) mismatchPost(w http.ResponseWriter, r *http.Request, sess *session) {
	if sess.role != accounts.RoleSuperuser {
		fail(w, http.StatusForbidden, "forbidden", "only a superuser can set which gateway this one is")
		return
	}
	var in struct {
		UUID string `json:"uuid"`
	}
	if !read(w, r, &in) {
		return
	}
	resp, err := s.Backend(control.Request{Op: control.OpMismatch, Sub: "take", Name: in.UUID})
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		reply(w, http.StatusConflict, map[string]any{"error": "refused", "message": resp.Error, "report": list(resp.Report), "problems": list(resp.Problems)})
	default:
		reply(w, http.StatusOK, map[string]any{"report": list(resp.Report)})
	}
}
