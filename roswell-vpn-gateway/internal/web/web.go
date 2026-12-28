// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package web is the web interface (SPEC §9). It runs as its own
// unprivileged user, terminates TLS, serves pages rendered on the server
// from embedded templates, and forwards every action to the API server.
// It holds no accounts, no configuration and no secrets beyond the session
// tokens passing through it.
package web

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/localzone"
	"roswell-vpn-gateway/internal/ratelimit"
)

//go:embed assets/*.html assets/*.css assets/*.js assets/*.svg
var assets embed.FS

// API is how the web server asks the API server. out receives the answer's
// JSON whatever the status is.
type API interface {
	Do(method, path, token string, body, out any) (status int, err error)
}

// cookieName uses the __Host- prefix: browsers then accept the cookie only
// with Secure, for this host alone and for the whole site.
const cookieName = "__Host-vgw"

// Login attempts allowed per source address per minute, before the account
// lockout of the API server even comes into play.
const loginsPerMinute = 10

// Server is the web interface.
type Server struct {
	API API
	Now func() time.Time
	// Release is the software version this gateway runs, for the comparison
	// with the other cluster member's.
	Release string

	tmpl    *template.Template
	csrfKey []byte

	// recent counts login attempts per address, and more of them per IPv6
	// /64 (D363); a full table forgets the oldest, never all of them (D296).
	recent *ratelimit.Windows
}

// New prepares the templates and the key that signs form tokens.
func New(api API) (*Server, error) {
	t, err := template.New("").Funcs(template.FuncMap{"inc": func(i int) int { return i + 1 }, "inView": inView, "hasPrefix": strings.HasPrefix, "ifaceKind": ifaceKind, "listbox": listBox, "listboxSuggest": listBoxSuggest, "chipOf": chipOf, "tagPicks": tagPicks, "tagChips": tagChips, "tagNote": tagNote, "find": findText, "opts": optFields, "optsFrom": optFieldsFrom, "asset": assetMark, "zoneNow": zoneNow}).ParseFS(assets, "assets/*.html")
	if err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &Server{API: &telling{API: api}, Now: time.Now, tmpl: t, csrfKey: key, recent: ratelimit.NewWindows(loginsPerMinute, time.Minute)}, nil
}

var (
	assetMarks = map[string]string{}
	assetOnce  sync.Once
)

// assetMark is a short mark of the content of the stylesheet or the
// script: it changes when the file does.
func assetMark(name string) string {
	assetOnce.Do(func() {
		for _, n := range []string{"style.css", "form.js"} {
			if data, err := assets.ReadFile("assets/" + n); err == nil {
				sum := sha256.Sum256(data)
				assetMarks[n] = hex.EncodeToString(sum[:8])
			}
		}
	})
	return assetMarks[name]
}

// Handler returns the HTTP handler, with the security headers on every
// answer.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(assets, "assets")
	// The stylesheet and the script are named in every page with a mark of
	// their content (D220), so that a browser asks for the new ones after
	// an upgrade and may keep the ones it has for good until then. Asked
	// for without the mark, or with an old one, they are checked every time.
	files := http.StripPrefix("/static/", http.FileServerFS(static))
	for _, name := range []string{"style.css", "form.js"} {
		mux.HandleFunc("GET /static/"+name, func(w http.ResponseWriter, r *http.Request) {
			mark := assetMark(name)
			w.Header().Set("ETag", `"`+mark+`"`)
			if r.URL.Query().Get("v") == mark {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			if r.Header.Get("If-None-Match") == `"`+mark+`"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			files.ServeHTTP(w, r)
		})
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/status", http.StatusSeeOther) })
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /login/code", s.secondPage)
	mux.HandleFunc("POST /login/code", s.second("/api/v1/login/code", "code.html"))
	mux.HandleFunc("POST /login/enrol", s.second("/api/v1/login/enrol", "enrol.html"))
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /status", s.status)
	mux.HandleFunc("GET /interfaces", s.interfaces)
	mux.HandleFunc("GET /vpn", s.vpnList)
	mux.HandleFunc("GET /vpn/edit", s.vpnEdit)
	mux.HandleFunc("POST /vpn/edit", s.vpnSave)
	mux.HandleFunc("POST /tunnels", s.tunnels)
	mux.HandleFunc("GET /interfaces/tunnel", s.tunnelsPage)
	mux.HandleFunc("GET /interfaces/cluster", s.clusterAddrPage)
	mux.HandleFunc("POST /interfaces/cluster", s.clusterAddrPost)
	mux.HandleFunc("GET /interfaces/loopback", s.loopbacksPage)
	mux.HandleFunc("GET /interfaces/loopback/edit", s.loopbackEditPage)
	mux.HandleFunc("POST /interfaces/loopback", s.loopbackPost)
	mux.HandleFunc("GET /interfaces/tunnel/edit", s.tunnelEditPage)
	mux.HandleFunc("GET /interfaces/tunnel/add", s.tunnelAddPage)
	mux.HandleFunc("POST /commit", s.commit)
	mux.HandleFunc("POST /gateway", s.gateway)
	mux.HandleFunc("GET /changes", s.changes)
	mux.HandleFunc("GET /changes/history", s.history)
	mux.HandleFunc("GET /logs", s.logsIndex)
	mux.HandleFunc("GET /logs/{log}", s.logsPage)
	mux.HandleFunc("GET /changes/history/{id}", s.historyCompare)
	mux.HandleFunc("POST /changes/history/{id}/load", s.historyLoad)
	mux.HandleFunc("POST /discard", s.discard)
	mux.HandleFunc("POST /confirm", s.confirm)
	mux.HandleFunc("GET /filter", s.filterPage)
	// The admin networks are a tab of Management (D391); a form of the
	// page of before, still open in a browser, saves there.
	mux.HandleFunc("POST /filter", s.adminNetworksPost)
	mux.HandleFunc("GET /management/admin-networks", s.adminNetworksPage)
	mux.HandleFunc("POST /management/admin-networks", s.adminNetworksPost)
	mux.HandleFunc("GET /interfaces/edit", s.ifaceEdit)
	mux.HandleFunc("POST /interfaces/edit", s.ifaceSave)
	mux.HandleFunc("GET /routing", s.routing)
	mux.HandleFunc("POST /routing", s.routingPost)
	mux.HandleFunc("GET /routing/bgp", s.bgpPage)
	mux.HandleFunc("POST /routing/bgp", s.bgpPost)
	mux.HandleFunc("GET /routing/bgp/status", s.bgpStatusPage)
	mux.HandleFunc("GET /routing/ospf/status", s.ospfStatusPage)
	mux.HandleFunc("POST /routing/bgp/status", s.bgpStatusPost)
	mux.HandleFunc("GET /routing/bgp/neighbor", s.bgpPeerPage)
	mux.HandleFunc("POST /routing/bgp/neighbor", s.bgpPeerPost)
	mux.HandleFunc("GET "+peerProfilesPath, s.peerProfilesPage)
	mux.HandleFunc("GET /routing-profiles/bgp-peer-profile", s.peerProfilePage)
	mux.HandleFunc("POST /routing-profiles/bgp-peer-profile", s.peerProfilePost)
	mux.HandleFunc("GET "+bfdProfilesPath, s.bfdProfilesPage)
	mux.HandleFunc("GET /routing-profiles/bfd-profile", s.bfdProfilePage)
	mux.HandleFunc("POST /routing-profiles/bfd-profile", s.bfdProfilePost)
	mux.HandleFunc("GET /routing/bgp/entry", s.bgpEntryPage)
	mux.HandleFunc("GET /routing/ospf", s.ospfPage)
	mux.HandleFunc("POST /routing/ospf", s.ospfPost)
	mux.HandleFunc("GET /routing/ospf/interface", s.ospfIfPage)
	mux.HandleFunc("POST /routing/ospf/interface", s.ospfIfPost)
	mux.HandleFunc("GET /routing/ospf/area", s.ospfAreaPage)
	mux.HandleFunc("POST /routing/ospf/area", s.ospfAreaPost)
	mux.HandleFunc("POST /routing/bgp/entry", s.bgpEntryPost)
	mux.HandleFunc("GET /cluster", s.clusterPage)
	mux.HandleFunc("GET /interfaces/vlan", s.ifaceVLANPage)
	mux.HandleFunc("POST /interfaces/vlan", s.ifaceVLANPost)
	mux.HandleFunc("GET /management/interface", s.mgmtInterfacesPage)
	mux.HandleFunc("POST /management/interface", s.mgmtInterfacesPost)
	mux.HandleFunc("GET /management/address", s.mgmtAddressPage)
	mux.HandleFunc("GET /management/address/edit", s.mgmtAddressEditPage)
	mux.HandleFunc("POST /management/address/edit", s.mgmtAddressEditPost)
	mux.HandleFunc("GET /management/routes", s.mgmtRoutesPage)
	mux.HandleFunc("POST /management/routes", s.mgmtRoutesPost)
	mux.HandleFunc("GET /management/names", s.mgmtNamesPage)
	mux.HandleFunc("POST /management/names", s.mgmtNamesPost)
	mux.HandleFunc("GET /management/time", s.mgmtTimePage)
	mux.HandleFunc("POST /management/time", s.mgmtTimePost)
	mux.HandleFunc("POST /cluster", s.clusterPost)
	mux.HandleFunc("GET /routing/vr", s.vrPage)
	// The routing table was a page of its own before it became a tab of
	// each Virtual Router.
	mux.HandleFunc("GET /routes", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
	})
	// Route maps, AS path lists and community lists: a list each, and a
	// page for one (D227).
	mux.HandleFunc("GET /routing-profiles/route-maps", s.routeMapsPage)
	mux.HandleFunc("GET /routing-profiles/route-map", s.routeMapPage)
	mux.HandleFunc("POST /routing-profiles/route-map", s.routeMapPost)
	mux.HandleFunc("GET /routing-profiles/route-map/rule", s.routeRulePage)
	mux.HandleFunc("POST /routing-profiles/route-map/rule", s.routeRulePost)
	for _, kind := range []string{"as-path", "community"} {
		mux.HandleFunc("GET /routing-profiles/"+kind+"-lists", s.bgpListsPage)
		mux.HandleFunc("GET /routing-profiles/"+kind+"-list", s.bgpListPage)
		mux.HandleFunc("POST /routing-profiles/"+kind+"-list", s.bgpListPost)
	}
	mux.HandleFunc("GET /routing-profiles/prefix-lists", s.prefixListsPage)
	mux.HandleFunc("GET /routing-profiles/prefix-list", s.prefixListPage)
	mux.HandleFunc("POST /routing-profiles/prefix-list", s.prefixListPost)
	// Prefix lists and route maps were one page before they became the
	// Routing Profiles branch of the menu.
	mux.HandleFunc("GET /policy", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/routing-profiles/route-maps", http.StatusSeeOther)
	})
	for _, path := range []string{"/objects/addresses", "/objects/tags"} {
		mux.HandleFunc("GET "+path, s.objectsPage)
		mux.HandleFunc("POST "+path, s.objectsPost)
	}
	for _, path := range []string{"/objects/ike-crypto", "/objects/ipsec-crypto"} {
		mux.HandleFunc("GET "+path, s.profilesPage)
		mux.HandleFunc("GET "+path+"/edit", s.profileEdit)
		mux.HandleFunc("POST "+path+"/edit", s.profileSave)
	}
	for _, path := range []string{"/objects/certificates", "/objects/cas", "/objects/trusted-cas"} {
		mux.HandleFunc("GET "+path, s.pkiPage)
		mux.HandleFunc("POST "+path, s.pkiPost)
	}
	// The address the certificates had before the Objects tree.
	mux.HandleFunc("GET /pki", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/objects/certificates", http.StatusSeeOther)
	})
	// System › Users, the page of each user, and Your Settings (D382). A
	// form of the list names the account in a field, a form of a user's
	// page by the address of that page.
	formName := func(r *http.Request) string { return strings.TrimSpace(r.PostFormValue("name")) }
	mux.HandleFunc("GET /users", s.usersPage)
	mux.HandleFunc("POST /users", func(w http.ResponseWriter, r *http.Request) { s.accountPost(w, r, formName(r)) })
	mux.HandleFunc("GET /users/edit", s.userPage)
	mux.HandleFunc("POST /users/edit", func(w http.ResponseWriter, r *http.Request) { s.accountPost(w, r, r.URL.Query().Get("name")) })
	mux.HandleFunc("POST /users/keys", func(w http.ResponseWriter, r *http.Request) { s.keysPost(w, r, r.URL.Query().Get("name")) })
	mux.HandleFunc("GET /settings", s.settingsPage)
	mux.HandleFunc("POST /settings/password", s.ownPassword)
	mux.HandleFunc("POST /settings/theme", s.ownTheme)
	// The Accounts page before (D362, D381): its address opens Users or
	// Your Settings, and its forms do what they did.
	mux.HandleFunc("GET /accounts", s.accountsMoved)
	mux.HandleFunc("POST /accounts", func(w http.ResponseWriter, r *http.Request) { s.accountPost(w, r, formName(r)) })
	mux.HandleFunc("POST /accounts/keys", func(w http.ResponseWriter, r *http.Request) { s.keysPost(w, r, formName(r)) })
	mux.HandleFunc("POST /account/password", s.ownPassword)
	mux.HandleFunc("POST /account/theme", s.ownTheme)
	mux.HandleFunc("GET /branding/{which}", s.brandImage)
	mux.HandleFunc("GET /system/login-page", s.loginPageSettings)
	mux.HandleFunc("POST /system/login-page", s.loginPagePost)
	mux.HandleFunc("GET /management/lldp", s.lldpPage)
	mux.HandleFunc("GET /troubleshooting", s.diagPage)
	mux.HandleFunc("GET /troubleshooting/capture/file", s.diagCaptureFile)
	mux.HandleFunc("GET /troubleshooting/{tab}", s.diagPage)
	mux.HandleFunc("POST /troubleshooting/{tab}", s.diagPost)
	mux.HandleFunc("POST /management/lldp", s.lldpPost)
	mux.HandleFunc("GET /authentication/ldap", s.ldapPage)
	mux.HandleFunc("POST /authentication/ldap", s.ldapPost)
	mux.HandleFunc("GET /authentication/radius", s.radiusPage)
	mux.HandleFunc("POST /authentication/radius", s.radiusPost)
	mux.HandleFunc("GET /authentication/tacacs", s.tacacsPage)
	mux.HandleFunc("POST /authentication/tacacs", s.tacacsPost)
	mux.HandleFunc("GET /management/snmp", s.snmpPage)
	mux.HandleFunc("GET /management/syslog", s.syslogPage)
	mux.HandleFunc("POST /management/syslog", s.syslogPost)
	mux.HandleFunc("GET /management/alerts", s.alertsPage)
	mux.HandleFunc("POST /management/alerts", s.alertsPost)
	mux.HandleFunc("GET /management/web", s.webCertPage)
	mux.HandleFunc("POST /management/web", s.webCertPost)
	mux.HandleFunc("POST /management/snmp", s.snmpPost)
	mux.HandleFunc("GET /management/snmp/user", s.snmpUserPage)
	mux.HandleFunc("POST /management/snmp/user", s.snmpUserPost)
	mux.HandleFunc("GET /system/mismatch", s.mismatchPage)
	mux.HandleFunc("POST /system/mismatch", s.mismatchPost)
	mux.HandleFunc("GET /system/bundle", s.bundleGet)
	mux.HandleFunc("GET /system/backups", s.backupsPage)
	mux.HandleFunc("POST /system/backups", s.backupsPost)
	mux.HandleFunc("GET /maintenance/updates", s.maintUpdatesPage)
	mux.HandleFunc("POST /maintenance/updates", s.maintUpdatesPost)
	mux.HandleFunc("GET /maintenance/power", s.maintPowerPage)
	mux.HandleFunc("POST /maintenance/power", s.maintPowerPost)
	mux.HandleFunc("POST /system/bundle", s.bundlePost)
	mux.HandleFunc("GET /config", s.config)
	mux.HandleFunc("POST /config", s.configPost)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// Nothing from anywhere else, no script but the site's own file, no
		// script written into a page, no framing.
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		// The address of a page is told to this site only, never to another.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if !strings.HasPrefix(r.URL.Path, "/static/") && !strings.HasPrefix(r.URL.Path, "/branding/") {
			h.Set("Cache-Control", "no-store")
		}
		// A request that changes something must come from one of this
		// site's own pages, without exception.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
			http.Error(w, "This request did not come from a page of this gateway.", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		mux.ServeHTTP(w, r)
	})
}

// sameOrigin reports whether a request that changes something came from
// one of this site's own pages.
//
// Browsers say so themselves in Sec-Fetch-Site, which a page cannot set or
// alter; that is believed first. A browser too old to send it is judged by
// the Origin header, or the Referer when there is no usable Origin.
//
// The Origin header alone is not enough: a browser sends "Origin: null"
// with a form whenever the page's referrer policy withholds the referrer,
// even to the same site.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	src := r.Header.Get("Origin")
	if src == "" || src == "null" {
		src = r.Header.Get("Referer")
	}
	u, err := url.Parse(src)
	return err == nil && src != "" && u.Scheme == "https" && u.Host == r.Host
}

func (s *Server) token(r *http.Request) string {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *Server) setCookie(w http.ResponseWriter, value string) {
	c := &http.Cookie{Name: cookieName, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// csrf is the form token of a session: a keyed digest of the session
// token, so it cannot be made without the cookie and need not be stored.
func (s *Server) csrf(token string) string {
	m := hmac.New(sha256.New, s.csrfKey)
	m.Write([]byte(token))
	return hex.EncodeToString(m.Sum(nil))
}

func (s *Server) csrfOK(r *http.Request, token string) bool {
	return token != "" && subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(s.csrf(token))) == 1
}

type page struct {
	Title, Section, Error string
	Here                  string // this page's own address, to come back to
	Notice                string
	User, Role, CSRF      string
	Seen                  int    // the revision of the candidate the page was made from (D363)
	Theme                 string // the admin's colour theme; "" follows the system
	External              bool   // the admin is a directory's: the password is not the gateway's (D280)
	Source                string // where the admin's account is from: "" the gateway, "ldap", "radius", "tacacs"
	CanWrite              bool
	Secret                string
	VPNText, Ports        string
	Pending               bool
	PortList              []port
	// Waiting are labels the other cluster member gave that no interface
	// of this gateway carries yet (D198).
	Waiting map[string]string
	// WaitingVLANs are VLANs of the other member that this gateway has no
	// Ethernet interface for (D199), in words.
	WaitingVLANs []string
	// StatusOf is the other member's name when the status shown is its
	// own, asked for over the cluster channel; StatusAge its age in seconds.
	StatusOf         string
	StatusAge        int
	Text             string
	Problems, Report []string
	// AskPassword: the account's password is asked again, for the address
	// the form goes to (D361).
	AskPassword  string
	Closed       []string // what a revocation did to the tunnels (D361)
	VPN          *vpnData
	Net          *netData
	PKI          []pkiItem
	PEM, PEMName string
	// PEMKeep: what is shown is not an object of its own (a certificate a
	// CA signed), so it has no Delete; CAPEM is the CA's certificate
	// shown beside a signed one; ShownCA lists what that CA issued (D323).
	PEMKeep        bool
	CAPEM, ShownCA string
	Accounts       []accountRow
	Person         *accountRow // the account of a user's page, or your own on Your Settings (D382)
	NoAccess       bool        // the role does not manage accounts (D382)
	SSHProblem     string      // why sshd takes none of their keys (D366)
	NewKey         newKey
	Again          again
	// Confirm is the question before an act that cannot be undone (D391).
	Confirm *confirmAsk
	// RouteForm is the static route whose form is open to change it, and
	// RouteIndex its place in the list (D393); none: the form adds a route.
	RouteForm  *netRoute
	RouteIndex int
	Roles      []string
	QR         template.HTML
	Over       overview
	Tiles      tiles
	Tunnels    []tunnelRow
	// Query is what a list is narrowed to by its filter box, and
	// FilterPath the page the box is on (D204, D206).
	Query, FilterPath string
	LabelChoices      []string
	Diff              []diffLine
	History           *historyData
	Logs              *logsData
	Filter            *filterData
	BGP               []bgpRow
	OSPF              []ospfJSON
	BFD               []bfdJSON
	Prof              *profData
	Obj               *objData
	Cluster           *clusterData
	System            *systemData
	PKIView, PKIPath  string
	PrefixForm        *prefixForm
	Tables            []routeTable
	VR                *netVR
	BGPRoutes         *bgpRoutes
	BGPStatus         *bgpStatus
	BGPDetail         *bgpDetail
	OSPFStatus        *ospfStatus
	BGPPeer           string // the neighbor of the BGP status page, if one
	BGPAsk            bool   // the page asks whether to reset the session
	// The BGP pages (D208): the instance being edited, and one neighbor.
	BGPForm      *netBGP
	BGPNew       bool
	Peer         *peerForm
	OSPFForm     *netOSPF
	OSPFNew      bool
	OSPFIf       *ospfIfForm
	OSPFArea     *ospfAreaForm
	Brand        *brandData
	BFDForm      *bfdForm
	BGPList      *bgpListForm
	Bundle       *bundlePage
	Backups      *backupsData
	Maint        *maintData // System, Maintenance (D374)
	MismatchData *mismatchData
	SNMP         *snmpData
	LLDP         *lldpData
	Syslog       *syslogData
	Alerts       *alertsData
	WebCerts     *webCertData
	LDAP         *ldapData
	// UpdatesStale: nothing is known about the operating system's updates (D287).
	UpdatesStale bool
	RADIUS       *radiusData
	TACACS       *tacacsData
	Diag         *diagData
	ClusterAddr  *clusterAddrData
	SNMPUser     *snmpUserForm
	MapForm      *mapForm
	RuleForm     *ruleForm
	Entry        *entryForm
	Sub          string
	Loop         *netLoop
	LoopNew      bool
	LoopOnly     string
	Tab          string
	// OverTabs are the tabs of the Overview (D377).
	OverTabs []overTab
	// Health is the Overview's strip, Updated the time of its look (D378).
	Health     *health
	Updated    string
	RoutesMore int
	Lookup     string
}

type port struct {
	Device, MAC, Label, Instance string
	Link                         bool
	Addresses                    []string
	Where                        string
	VR                           string   // the Virtual Router, for the Interfaces page
	Comment                      string   // the comment of the interface its label is
	Tags                         []string // and its tags
	// Parent and VLAN are set on a VLAN sub-interface (D189).
	Parent       string
	VLAN         int
	Configured   []string
	IsConfigured bool
	// Speed in Mbit/s and Duplex as the card says them (D247); the product
	// shows them and sets neither.
	Speed  int
	Duplex string
}

// SpeedText writes the speed as it is said: "10 Gbit/s", "100 Mbit/s"; ""
// when the card does not say.
func (p port) SpeedText() string {
	switch {
	case p.Speed <= 0:
		return ""
	case p.Speed >= 1000 && p.Speed%1000 == 0:
		return fmt.Sprintf("%d Gbit/s", p.Speed/1000)
	case p.Speed >= 1000:
		return fmt.Sprintf("%.1f Gbit/s", float64(p.Speed)/1000)
	}
	return fmt.Sprintf("%d Mbit/s", p.Speed)
}

// DuplexText names the duplex; DuplexBad reports one that is said and is
// not full, which is shown in red.
func (p port) DuplexText() string {
	return map[string]string{"full": "Full", "half": "Half", "unknown": "Unknown"}[p.Duplex]
}
func (p port) DuplexBad() bool { return p.Duplex != "" && p.Duplex != "full" }

// Roles that may change the configuration. The API server decides; this
// only keeps buttons off the page that it would refuse.
func canWrite(role string) bool { return role == "superuser" || role == "admin" }

// withSub adds to the address that a save leads to the part of the page
// that was open: the "sub" of the form's target (D380, D381). The address
// has a query already.
func withSub(to string, r *http.Request) string {
	if sub := r.URL.Query().Get("sub"); sub != "" {
		return to + "&sub=" + url.QueryEscape(sub)
	}
	return to
}

func (s *Server) render(w http.ResponseWriter, status int, name string, p page) {
	// The pages before the login carry the gateway's notice and pictures.
	if p.Brand == nil && (name == "login.html" || name == "code.html") {
		p.Brand = s.brand()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The page is made whole first: a heading of a box then gets its
	// picture (D231), and a page that fails half way is not sent as half.
	var b bytes.Buffer
	if err := s.tmpl.ExecuteTemplate(&b, name, p); err != nil {
		log.Printf("web: page %s: %v", name, err)
		http.Error(w, "This page could not be made.", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(withLegendIcons(formsSeen(b.Bytes(), p.CSRF, p.Seen)))
}

// clientHost is the address the request came from.
func clientHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return host
}

// limited reports whether a source has tried to log in too often.
func (s *Server) limited(r *http.Request) bool {
	return !s.recent.Allow(ratelimit.Source(clientHost(r)), s.Now())
}

// crowded reports whether the whole IPv6 /64 of a source has. That alone
// refuses nobody here: the API server knows the addresses somebody logged in
// from, which must not be shut out by their neighbours (D364), and refuses
// the others before it checks anything. It is not asked for the second step,
// which follows a password that was right: the code is guarded by the
// account's own count.
func (s *Server) crowded(r *http.Request) bool {
	return !s.recent.AllowNetwork(ratelimit.Source(clientHost(r)), s.Now())
}

// tooMany answers a source that tries too often.
func (s *Server) tooMany(w http.ResponseWriter) {
	s.render(w, http.StatusTooManyRequests, "login.html", page{Title: "Log in", Error: "This address tried to log in too many times. Wait a minute, then try again."})
}

type apiError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

type loginAnswer struct {
	apiError
	Token  string `json:"token"`
	Name   string `json:"name"`
	Role   string `json:"role"`
	Next   string `json:"next"`
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// loginPage leaves a session there may be alone (D363): a link from another
// site comes without the cookie, as if there were none, and an answer that
// deletes it would log the admin out.
func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "login.html", page{Title: "Log in"})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if s.limited(r) {
		s.tooMany(w)
		return
	}
	var ans loginAnswer
	// The browser's address goes along for the gateway's log of logins.
	ask := map[string]any{"name": r.PostFormValue("name"), "password": r.PostFormValue("password"), "from": clientHost(r)}
	if s.crowded(r) {
		ask["crowded"] = true
	}
	status, err := s.API.Do("POST", "/api/v1/login", "", ask, &ans)
	switch {
	case err != nil:
		s.render(w, http.StatusBadGateway, "login.html", page{Title: "Log in", Error: "The gateway cannot do login checks now."})
	case status == http.StatusTooManyRequests:
		s.tooMany(w)
	case status != http.StatusOK:
		s.render(w, status, "login.html", page{Title: "Log in", Error: ans.Message})
	case ans.Next == "enrol":
		s.setCookie(w, ans.Token)
		s.render(w, http.StatusOK, "enrol.html", page{Title: "Two-step login", Secret: grouped(ans.Secret),
			QR: qrSVG(ans.URI), User: strings.TrimSpace(r.PostFormValue("name"))})
	case ans.Next == "":
		// An admin of a directory that asks no second factor of the
		// gateway's (D279): the login is done.
		s.setCookie(w, ans.Token)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		s.setCookie(w, ans.Token)
		http.Redirect(w, r, "/login/code", http.StatusSeeOther)
	}
}

// grouped writes a key in groups of four, as people type it.
func grouped(secret string) string {
	var b strings.Builder
	for i, c := range secret {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(c)
	}
	return b.String()
}

func (s *Server) secondPage(w http.ResponseWriter, r *http.Request) {
	if s.token(r) == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, http.StatusOK, "code.html", page{Title: "Second factor"})
}

// second finishes a login with a code: the usual code, or the one that
// confirms a new second factor.
func (s *Server) second(path, tmpl string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := s.token(r)
		if tok == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if s.limited(r) {
			s.tooMany(w)
			return
		}
		var ans loginAnswer
		status, err := s.API.Do("POST", path, tok, map[string]string{"code": r.PostFormValue("code")}, &ans)
		switch {
		case err != nil:
			s.render(w, http.StatusBadGateway, "login.html", page{Title: "Log in", Error: "The gateway cannot do login checks now."})
		case status == http.StatusOK:
			// The session has a new token now that both factors are given.
			if ans.Token != "" {
				s.setCookie(w, ans.Token)
			}
			http.Redirect(w, r, "/status", http.StatusSeeOther)
		case tmpl == "enrol.html" && ans.Error == "code_wrong":
			// The key cannot be shown again: it is not kept here. A wrong
			// code during set-up starts the login over.
			s.setCookie(w, "")
			s.render(w, status, "login.html", page{Title: "Log in", Error: "The code is not correct. To get a new key, log in again."})
		case ans.Error == "login_failed" && tmpl == "code.html":
			s.render(w, status, "code.html", page{Title: "Second factor", Error: "The code is not correct."})
		default:
			s.setCookie(w, "")
			s.render(w, status, "login.html", page{Title: "Log in", Error: ans.Message})
		}
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	// The session ends whether or not the form's check is right: one made
	// before vgw-web restarted fails it, and the session must not outlive
	// the logout. Ending a session is all another site could make happen.
	if tok := s.token(r); tok != "" {
		_, _ = s.API.Do("POST", "/api/v1/logout", tok, map[string]string{}, &apiError{})
	}
	s.setCookie(w, "")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// session returns who is logged in, or sends the browser to the login page.
// The cookie is deleted only when the request came with one that the API
// server does not accept (D363): a browser sends none with a link from
// another site, and one is still good when the API server does not answer.
func (s *Server) session(w http.ResponseWriter, r *http.Request) (tok string, who struct{ Name, Role, Theme, Source string }, ok bool) {
	tok = s.token(r)
	if tok != "" {
		status, err := s.API.Do("GET", "/api/v1/session", tok, nil, &who)
		if err == nil && status == http.StatusOK {
			return tok, who, true
		}
		if err == nil && status == http.StatusUnauthorized {
			s.setCookie(w, "")
		}
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
	return "", who, false
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Overview", "status")
	if !ok {
		return
	}
	// The auditor may not see the status (SPEC §9): its first page is the
	// logs, which are its work (D389).
	if p.Role == "auditor" {
		http.Redirect(w, r, "/logs", http.StatusSeeOther)
		return
	}
	tunnels, ports := s.liveStatus(tok, &p)
	p.UpdatesStale = p.Over.Updates.Stale(s.Now())
	p.PortList = ports
	for _, pt := range ports {
		p.Tiles.Ports++
		if pt.Link {
			p.Tiles.LinkUp++
		}
	}
	for _, t := range tunnels {
		row := tunnelRow{Name: t.Name, State: t.State, Class: stateClass(t.State), Peer: t.Peer, Since: t.Since,
			In: bytesText(t.BytesIn), Out: bytesText(t.BytesOut), Parts: t.Parts, PartsUp: t.PartsUp}
		var d []string
		if t.IKE != "" {
			d = append(d, t.IKE)
		}
		if t.Outside != "" {
			d = append(d, t.TunnelInterface+" on "+t.Outside)
		}
		if t.Parts > 1 {
			d = append(d, fmt.Sprintf("%d of %d parts up", t.PartsUp, t.Parts))
		}
		row.Detail = strings.Join(d, " · ")
		if t.State != "up" && t.State != "p1" {
			row.Since, row.In, row.Out = "", "", ""
		}
		if t.State != "disabled" && t.State != "not on this gateway" {
			p.Tiles.VPNTotal++
		}
		if t.State == "up" {
			p.Tiles.VPNUp++
		}
		p.Tunnels = append(p.Tunnels, row)
	}
	// What the configuration says of each line, to be found by: the tags
	// and the comment of a VPN Connection and of an interface.
	var quiet page
	if d := s.loadVPN(tok, &quiet); d != nil {
		for i := range p.Tunnels {
			for _, v := range d.Connections {
				if v.Name == p.Tunnels[i].Name {
					p.Tunnels[i].Comment, p.Tunnels[i].Tags = v.Comment, v.Tags
				}
			}
		}
	}
	p.Net = s.loadNet(tok, &quiet)
	joinPorts(&p)
	// What needs action first, the strip and the tiles' health (D378),
	// from all the lines; and the time of this look, for a page that
	// reloads itself.
	sortAndJudge(&p)
	p.Updated = localzone.In(s.Now()).Format("15:04:05")
	// The lists are on tabs (D377). BGP, OSPF, BFD and Watchdog are there
	// only when they have something to show; any other tab is the first.
	events := 0
	if p.Over.Watch != nil {
		events = len(p.Over.Watch.Events)
	}
	has := map[string]bool{"vpn": true, "interfaces": true, "bgp": len(p.BGP) > 0, "ospf": len(p.OSPF) > 0, "bfd": len(p.BFD) > 0, "watchdog": events > 0}
	p.Tab = r.URL.Query().Get("tab")
	if !has[p.Tab] {
		p.Tab = "vpn"
	}
	// Narrowed to what was typed in the filter box: every word must be
	// somewhere in the line, in any of its fields (D204). The filter keeps
	// the tab.
	p.FilterPath = "/status"
	if p.Tab != "vpn" {
		p.FilterPath = "/status?tab=" + p.Tab
	}
	if p.Query = strings.TrimSpace(r.URL.Query().Get("q")); p.Query != "" {
		p.Tunnels = found(p.Tunnels, p.Query)
		p.BGP = found(p.BGP, p.Query)
		p.OSPF = found(p.OSPF, p.Query)
		p.BFD = found(p.BFD, p.Query)
		p.PortList = found(p.PortList, p.Query)
	}
	p.OverTabs = []overTab{{"vpn", "VPN Connections", len(p.Tunnels)}, {"interfaces", "Interfaces", len(p.PortList)}}
	for _, t := range []overTab{{"bgp", "BGP", len(p.BGP)}, {"ospf", "OSPF", len(p.OSPF)}, {"bfd", "BFD", len(p.BFD)}, {"watchdog", "Watchdog", events}} {
		if has[t.Key] {
			p.OverTabs = append(p.OverTabs, t)
		}
	}
	s.render(w, http.StatusOK, "status.html", p)
}

// findText is everything a line of the Overview holds, as one lower-case
// text: what the filter box searches.
func findText(row ...any) string { return strings.ToLower(fmt.Sprintf("%v", row)) }

// found keeps the lines that hold every word of the query.
func found[T any](rows []T, query string) []T {
	words := strings.Fields(strings.ToLower(query))
	out := rows[:0:0]
	for _, row := range rows {
		text, all := findText(row), true
		for _, w := range words {
			all = all && strings.Contains(text, w)
		}
		if all {
			out = append(out, row)
		}
	}
	return out
}

// overTab is a tab of the Overview: its key in the address, its name and
// the number of lines it shows.
type overTab struct {
	Key, Name string
	Count     int
}
