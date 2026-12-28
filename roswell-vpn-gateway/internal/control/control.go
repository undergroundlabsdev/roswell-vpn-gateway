// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package control is how the command-line tool talks to vgwd: one request
// and one answer per connection, as JSON, over a Unix socket that only
// root can open.
//
// This is the first, local form of the interface. The web interface and
// the unprivileged API process of SPEC §9 are built in front of it later;
// until then only root on the gateway itself can configure it.
package control

import (
	"encoding/json"
	"fmt"
	"net"
	"time"

	"roswell-vpn-gateway/internal/filterrender"
	"roswell-vpn-gateway/internal/osupdate"
)

// Operations.
// ConfirmConversion is the Sub of OpConfirm that vgw-api sends after a
// login: a login to the web interface proves that the management network
// reaches the gateway, which is what a first conversion waits to hear
// (SPEC §3 step 7, D305). It keeps nothing else.
const ConfirmConversion = "conversion"

const (
	OpShow            = "show"          // Which: running | candidate | revisions | revision (Name: its ID)
	OpLoad            = "load"          // Text: a whole configuration, becomes the candidate
	OpLoadRevision    = "load-revision" // Name: a kept revision's ID, becomes the candidate (D318)
	OpBackup          = "backup"        // Sub: status | scan (Name: server, Port) | test | run (D320)
	OpAlerts          = "alerts"        // Sub: status | test (D375): the answer as JSON in Text
	OpValidate        = "validate"      // checks the candidate
	OpCommit          = "commit"
	OpDiscard         = "discard"
	OpStatus          = "status"
	OpPorts           = "ports"
	OpLabel           = "label"     // Label and Device; an empty Device clears the label
	OpLabelsIn        = "labels-in" // Text: the other cluster member's labels and VLANs, as JSON (from vgwd itself only)
	OpBundle          = "bundle"    // Sub "export", "show" or "import", Name the file, Text the passphrase (SPEC §8.10); "export-data", "show-data", "import-data" carry the bundle in Data instead of a file (D236)
	OpVLAN            = "vlan"      // Sub "add" with Device and VLAN, or "delete" with Device (the VLAN's own)
	OpPKI             = "pki"       // Sub says what; see the PKI* constants
	OpOverview        = "overview"
	OpConfirm         = "confirm"          // keeps a commit on trial; Since says when the caller's connection began. Sub ConfirmConversion keeps a first conversion instead (D305)
	OpFilter          = "filter"           // the packet filter in force, with counters
	OpRoutes          = "routes"           // the routing tables as the routing daemon has them
	OpBGPRoutes       = "bgp-routes"       // the routes exchanged with one BGP neighbor (Name: Virtual Router, Neighbor)
	OpLoginNotice     = "login-notice"     // the notice of the login page in force (D239): Text; Unset when it is the product's own
	OpLLDP            = "lldp"             // the neighbors heard over LLDP (D247)
	OpFailover        = "failover"         // this member's role for the cluster addresses (D248)
	OpFailoverRelease = "failover-release" // hand the cluster addresses to the other member
	OpAsset           = "asset"            // a picture of the login page (D241): Sub "put" keeps Data and answers its name in Text; Sub "get" answers the one named in Name
	OpMismatch        = "mismatch"         // the configuration mismatch of SPEC §8.8: what there is to choose from; Sub "take" with Name a gateway's UUID makes this gateway that one
	OpOSPFStatus      = "ospf-status"      // OSPF of one Virtual Router as it runs: neighbors, interfaces, routes and the link-state database (Name: Virtual Router)
	OpBGPClear        = "bgp-clear"        // ask one BGP neighbor for its routes again, send it ours again, or reset the session (Name: Virtual Router, Neighbor, Sub: in | out | session)
	OpBGPStatus       = "bgp-status"       // BGP of one Virtual Router as it runs: its peers and its table; with Neighbor, that peer in full (Name: Virtual Router)
	OpDiag            = "diag"             // a troubleshooting tool (D261): Diag says which, and with what
	OpBGPDetail       = "bgp-detail"       // the routing daemon's detail-routes report of one Virtual Router (Name), with the defaults filled in (D256)
	OpIKEAlgs         = "ike-algs"         // the algorithm keywords the installed strongSwan does not have (D278), in Missing; Unset while no IKE daemon runs to be asked
	OpAdminAuth       = "admin-auth"       // where admins are known beside the gateway's own accounts (D279), as JSON of AdminAuth in Text; Which: running (only what is enabled) | candidate
	// OpCluster is everything about the cluster (SPEC §8): Sub says what,
	// Text carries the question and the answer as JSON. From root: status,
	// establish, join, leave. From the cluster channel's own process, on
	// its own socket: what package cluster's Root asks.
	OpCluster = "cluster"
	// OpSystem reads the gateway's management settings as its operating
	// system has them now (D174): the answer is in Response.System.
	OpSystem = "system"
	// OpAccounts is the API server telling what the admin accounts are
	// now, for the other member of a cluster, and being handed the other
	// member's when they are to replace them (SPEC §8.2). Text holds an
	// AccountsReport; the answer's Text an AccountsReply.
	OpAccounts = "accounts"
	// OpPing is the watchdog asking whether vgwd answers (D315): Text is
	// PingOK, or PingBusy while a commit or start-up holds vgwd longer
	// than the watchdog waits.
	OpPing = "ping"
	// OpWatch is what the watchdog saw and did: Text is its status as JSON.
	OpWatch = "watch"
	// OpRestart restarts a daemon on an admin's request, at once and not
	// through the candidate (D340). Sub RestartIKE: the IKE daemons of
	// the Outside interfaces in Name ("OUT-0001 OUT-0003"), or all of
	// them when Name is empty; vgwd then loads their VPN Connections
	// again. From root only.
	OpRestart = "restart"
	// OpUpdates is the updates of the operating system (D374): Sub
	// "status" (the answer in Response.Updates), "check" (refresh the
	// package lists now, in the background), "install" (install all waiting
	// updates now; in a cluster the other member follows). Install is for
	// root and a superuser.
	OpUpdates = "updates"
	// OpPower restarts (Sub "restart") or shuts down (Sub "shutdown") the
	// gateway, a few seconds after the answer (D374). For root and a
	// superuser.
	OpPower = "power"
)

// What OpRestart restarts.
const RestartIKE = "ike"

// Answers to OpPing.
const (
	PingOK   = "ok"
	PingBusy = "busy"
)

// PKI operations (Request.Sub).
const (
	PKIList        = "list"
	PKICACreate    = "ca-create"    // Name, CN, KeyType (D345)
	PKIIssue       = "issue"        // Name, CA, CN, SANs, KeyType (D345)
	PKIImportCert  = "import-cert"  // Name, PEM (certificate), KeyPEM
	PKIImportPeer  = "import-peer"  // Name, PEM: a peer's own certificate, to pin
	PKIShow        = "show"         // Name: the certificate as PEM; with CA, Name is the serial of a certificate it signed (D323)
	PKISign        = "sign"         // CA, Name, PEM (a peer's request), SANs (replace the request's names): Text is the certificate (D323)
	PKIRevoke      = "revoke"       // CA, Name (the serial of a certificate it issued): on its revocation list (D323)
	PKIImportTrust = "import-trust" // Name, PEM: a CA whose certificates are accepted
	PKIImportCRL   = "import-crl"   // Name (trusted CA), PEM
	PKIRenewCRL    = "renew-crl"    // Name (a CA of this gateway): its revocation list signed again now (D342)
	PKIDelete      = "delete"       // Name, and Which: PKIKindCA, PKIKindCert (also a peer's) or PKIKindTrusted (D262)
)

// Request is what the tool sends.
type Request struct {
	// Root is true when the process that sent the request runs as root
	// (the command-line tool on the console), as the kernel says (D293).
	// It is set by the server, never read from the request.
	Root bool `json:"-"`

	Op string `json:"op"`
	// Port: with OpBackup scan, the server's SSH port (D320).
	Port int `json:"port,omitempty"`
	// By is who asks, for the history of the configuration (D318): the
	// admin's account, as the API server says, or the user of "vgw".
	By string `json:"by,omitempty"`
	// Role is the role of the admin who asks through the API server, for
	// what depends on more than the API server knows (D361). Root, with
	// "vgw", has none.
	Role string `json:"role,omitempty"`
	// Base is the revision of the candidate that a request which replaces it
	// was made from: it is refused when the candidate has another. Seen is
	// the one that was on the page of who asks: refused when somebody else
	// changed the candidate since. Typed: the change holds a secret that was
	// typed (D363).
	Base   int    `json:"base,omitempty"`
	Seen   int    `json:"seen,omitempty"`
	Typed  bool   `json:"typed,omitempty"`
	Which  string `json:"which,omitempty"`
	Text   string `json:"text,omitempty"`
	Label  string `json:"label,omitempty"`
	Device string `json:"device,omitempty"`
	VLAN   int    `json:"vlan,omitempty"`
	// Since is when the connection the request came over began, in
	// nanoseconds since 1970; 0 on the gateway's own console.
	Since int64 `json:"since,omitempty"`

	Neighbor string `json:"neighbor,omitempty"`

	// Diag goes with OpDiag.
	Diag *DiagRequest `json:"diag,omitempty"`

	Sub string `json:"sub,omitempty"`
	// Data is a file that comes with the request: a gateway bundle (D236).
	Data   []byte   `json:"data,omitempty"`
	Name   string   `json:"name,omitempty"`
	CA     string   `json:"ca,omitempty"`
	CN     string   `json:"cn,omitempty"`
	SANs   []string `json:"sans,omitempty"`
	PEM    string   `json:"pem,omitempty"`
	KeyPEM string   `json:"key_pem,omitempty"`
	// KeyType: with PKICACreate and PKIIssue, the key's type, one of
	// pki.Offered; empty for the default (D345).
	KeyType string `json:"key_type,omitempty"`
}

// Response is what vgwd answers.
type Response struct {
	OK bool `json:"ok"`
	// History: with OpShow Which "revisions", the kept revisions, newest
	// first, and Running, the running configuration as one (D318).
	History []Revision `json:"history,omitempty"`
	// Backup: with OpBackup, and on OpStatus and the Overview, the
	// scheduled backups of this gateway (D320).
	Backup  *BackupInfo `json:"backup,omitempty"`
	Running *Revision   `json:"running,omitempty"`
	// Expiry: on OpStatus, what expires soon or has expired (D317).
	Expiry []Expiry `json:"expiry,omitempty"`
	Error  string   `json:"error,omitempty"`
	// Changed: refused as the candidate is not the one the request was made
	// from. CandidateRevision is the one it has now (D363).
	Changed           bool     `json:"changed,omitempty"`
	CandidateRevision int      `json:"candidate_revision,omitempty"`
	Text              string   `json:"text,omitempty"`
	Device            string   `json:"device,omitempty"` // the device OpVLAN made
	Problems          []string `json:"problems,omitempty"`
	// Data is a file that goes with the answer: a gateway bundle (D236).
	Data    []byte   `json:"data,omitempty"`
	Report  []string `json:"report,omitempty"`
	Pending bool     `json:"pending,omitempty"`
	Ports   []Port   `json:"ports,omitempty"`
	// Waiting are labels the other cluster member gave that this member
	// has no interface for yet: label to the other member's device.
	Waiting map[string]string `json:"waiting,omitempty"`
	// WaitingVLANs are VLANs of the other member that this member has no
	// Ethernet interface for, in words.
	WaitingVLANs []string       `json:"waiting_vlans,omitempty"`
	PKI          []PKIItem      `json:"pki,omitempty"`
	Tunnels      []Tunnel       `json:"tunnels,omitempty"`
	BGP          []Neighbor     `json:"bgp,omitempty"`
	OSPF         []OSPFNeighbor `json:"ospf,omitempty"`
	BFD          []BFDPeer      `json:"bfd,omitempty"`
	Routes       []Route        `json:"routes,omitempty"`
	BGPRoutes    *BGPRoutes     `json:"bgp_routes,omitempty"`
	BGPStatus    *BGPStatus     `json:"bgp_status,omitempty"`
	BGPDetail    *BGPDetail     `json:"bgp_detail,omitempty"`
	OSPFStatus   *OSPFStatus    `json:"ospf_status,omitempty"`
	Mismatch     *Mismatch      `json:"mismatch,omitempty"`
	// Missing: algorithm keywords the installed strongSwan lacks (OpIKEAlgs).
	Missing []string `json:"missing,omitempty"`
	// Unset: the setting asked for has no value of the admin's (OpLoginNotice).
	Unset    bool           `json:"unset,omitempty"`
	LLDP     []LLDPNeighbor `json:"lldp,omitempty"`
	Diag     *Diag          `json:"diag,omitempty"`
	Failover *Failover      `json:"failover,omitempty"`
	// LoginImages are the login page's own pictures that are in force and here (OpLoginNotice).
	LoginImages map[string]string `json:"login_images,omitempty"`
	// Gateway and GatewayName say whose view of the configuration a text
	// from OpShow is to be read as: this gateway's UUID and host name.
	Gateway     string `json:"gateway,omitempty"`
	GatewayName string `json:"gateway_name,omitempty"`
	// Members: with OpShow, the gateways of the cluster, this one first.
	Members []Member `json:"members,omitempty"`
	// Member is the other member's status, in answer to OpStatus with
	// Which set to WhichPeer.
	Member *MemberStatus `json:"member,omitempty"`
	// System answers OpSystem.
	System *SystemNow `json:"system,omitempty"`
	// RoutesMore is the number of routes OpRoutes left out because a
	// routing instance has too many to list.
	RoutesMore int       `json:"routes_more,omitempty"`
	Overview   *Overview `json:"overview,omitempty"`
	// ConfirmSeconds is set by a commit that is on trial: the time left
	// to confirm it.
	ConfirmSeconds int                  `json:"confirm_seconds,omitempty"`
	Filter         []filterrender.Chain `json:"filter,omitempty"`
	// Updates answers OpUpdates (D374).
	Updates *Updates `json:"updates,omitempty"`
}

// Tunnel is the state of one VPN Connection as OpStatus reports it.
type Tunnel struct {
	Name            string `json:"name"`
	State           string `json:"state"`
	Outside         string `json:"outside"`
	TunnelInterface string `json:"tunnel_interface"`
	Peer            string `json:"peer"`
	LocalID         string `json:"local_id"`
	PeerID          string `json:"peer_id"`
	IKE             string `json:"ike"`
	Since           string `json:"since"`
	BytesIn         uint64 `json:"bytes_in"`
	BytesOut        uint64 `json:"bytes_out"`
	Parts           int    `json:"parts"`
	PartsUp         int    `json:"parts_up"`
	// Detail is the IKE daemon's own listing of the VPN Connection.
	Detail string `json:"detail,omitempty"`
}

// Neighbor is the state of one BGP neighbor as OpStatus reports it.
type Neighbor struct {
	VirtualRouter string `json:"virtual_router"`
	Address       string `json:"address"`
	Description   string `json:"description"`
	RemoteAS      uint32 `json:"remote_as"`
	State         string `json:"state"`
	Detail        string `json:"detail"`
	Since         string `json:"since"`
	Received      int    `json:"received"`
	Sent          int    `json:"sent"`
	BFD           bool   `json:"bfd"`
}

// OSPFNeighbor is one OSPF neighbor as OpStatus reports it, or an
// interface that has none (Neighbor empty, State down).
type OSPFNeighbor struct {
	VirtualRouter string `json:"virtual_router"`
	Interface     string `json:"interface"`
	Family        string `json:"family"`
	Neighbor      string `json:"neighbor"`
	State         string `json:"state"`
	Detail        string `json:"detail"`
	Since         string `json:"since"`
}

// BGPStatus is what OpBGPStatus reports (D226): BGP of one Virtual Router
// as the routing daemon runs it. Peers and Routes are always there; Peer is
// one neighbor in full, when one was asked for.
type BGPStatus struct {
	VirtualRouter string          `json:"virtual_router"`
	Running       bool            `json:"running"` // BGP of this Virtual Router is in force
	LocalAS       uint32          `json:"local_as"`
	RouterID      string          `json:"router_id"`
	Peers         []BGPPeerStatus `json:"peers"`
	Routes        []BGPTableRoute `json:"routes"`
	// RoutesMore is how many paths are left out, as the table is too large
	// to list (D363).
	RoutesMore int            `json:"routes_more,omitempty"`
	Peer       *BGPPeerDetail `json:"peer,omitempty"`
	PeerRoutes *BGPRoutes     `json:"peer_routes,omitempty"`
}

// BGPDetail is what OpBGPDetail reports (D256): every path of every
// network in the BGP table of a Virtual Router, as the routing daemon's
// detail-routes report gives them. A value the report leaves out because
// it is the default is filled in, and marked as such.
type BGPDetail struct {
	VirtualRouter    string `json:"virtual_router"`
	Running          bool   `json:"running"`
	LocalAS          uint32 `json:"local_as"`
	RouterID         string `json:"router_id"`
	DefaultLocalPref int    `json:"default_local_pref"`
	// DefaultMED is what a route without a MED counts as: 0, or the highest
	// value where the instance has "MED Missing as Worst" (D263).
	DefaultMED int              `json:"default_med"`
	Routes     []BGPDetailRoute `json:"routes"`
}

// BGPDetailRoute is one path. The ...Default fields are true where the
// report did not give the value and the default stands in its place.
type BGPDetailRoute struct {
	Family           string   `json:"family"`
	Prefix           string   `json:"prefix"`
	Paths            int      `json:"paths"` // of this network
	ASPath           string   `json:"as_path"`
	NextHops         []string `json:"next_hops"`
	From             string   `json:"from"`
	PeerRouterID     string   `json:"peer_router_id"`
	PeerType         string   `json:"peer_type"`
	Origin           string   `json:"origin"`
	Metric           int      `json:"metric"`
	MetricDefault    bool     `json:"metric_default"`
	LocalPref        int      `json:"local_pref"`
	LocalPrefDefault bool     `json:"local_pref_default"`
	Weight           int      `json:"weight"`
	WeightDefault    bool     `json:"weight_default"`
	Valid            bool     `json:"valid"`
	Sourced          bool     `json:"sourced"`
	Local            bool     `json:"local"`
	Best             bool     `json:"best"`
	Reason           string   `json:"reason"`
	Community        string   `json:"community"`
	LargeCommunity   string   `json:"large_community"`
	ExtCommunity     string   `json:"ext_community"`
	LastUpdate       string   `json:"last_update"`
}

// BGPPeerStatus is one neighbor in the list of peers.
type BGPPeerStatus struct {
	Address     string `json:"address"`
	Description string `json:"description"`
	Profile     string `json:"profile"`
	RemoteAS    uint32 `json:"remote_as"`
	State       string `json:"state"`  // up, connecting, down, disabled
	Detail      string `json:"detail"` // the routing daemon's own word for the state
	Since       string `json:"since"`
	Received    int    `json:"received"` // prefixes, all address families
	Sent        int    `json:"sent"`
	MsgReceived int    `json:"msg_received"`
	MsgSent     int    `json:"msg_sent"`
	BFD         bool   `json:"bfd"`
}

// BGPTableRoute is one path of the BGP table. LocalPref and Metric are -1
// when not set.
type BGPTableRoute struct {
	Family    string `json:"family"` // ipv4, ipv6
	Prefix    string `json:"prefix"`
	NextHop   string `json:"next_hop"`
	From      string `json:"from"` // the neighbor it came from; "" for a route of this gateway's own
	ASPath    string `json:"as_path"`
	Origin    string `json:"origin"`
	LocalPref int    `json:"local_pref"`
	Metric    int    `json:"metric"`
	Weight    int    `json:"weight"`
	Valid     bool   `json:"valid"`
	Best      bool   `json:"best"`
	Multipath bool   `json:"multipath"`
	Reason    string `json:"reason"` // why it is the best path, in the routing daemon's words
}

// BGPPeerDetail is one neighbor in full.
type BGPPeerDetail struct {
	Address        string          `json:"address"`
	Found          bool            `json:"found"` // the routing daemon knows the neighbor
	State          string          `json:"state"`
	Detail         string          `json:"detail"`
	Since          string          `json:"since"`
	RemoteAS       uint32          `json:"remote_as"`
	LocalAS        uint32          `json:"local_as"`
	External       bool            `json:"external"`
	RemoteRouterID string          `json:"remote_router_id"`
	Hostname       string          `json:"hostname"`
	Profile        string          `json:"profile"`
	LocalAddress   string          `json:"local_address"`
	RemoteAddress  string          `json:"remote_address"`
	HoldTime       int             `json:"hold_time"` // seconds, as negotiated
	Keepalive      int             `json:"keepalive"`
	Established    int             `json:"established"` // times the session came up
	Dropped        int             `json:"dropped"`
	LastReset      string          `json:"last_reset"`
	LastResetAgo   string          `json:"last_reset_ago"`
	BFD            string          `json:"bfd"`
	GRLocal        string          `json:"gr_local"`
	GRRemote       string          `json:"gr_remote"`
	Capabilities   []string        `json:"capabilities"`
	Messages       []BGPMessages   `json:"messages"`
	Families       []BGPPeerFamily `json:"families"`
	Dropped4       []BGPCount      `json:"prefix_stats"`
}

// BGPMessages is one kind of message with how many were sent and received.
type BGPMessages struct {
	Kind     string `json:"kind"`
	Sent     int    `json:"sent"`
	Received int    `json:"received"`
}

// BGPPeerFamily is what one address family of a neighbor exchanges.
type BGPPeerFamily struct {
	Family   string `json:"family"`
	Accepted int    `json:"accepted"`
	Sent     int    `json:"sent"`
}

// BGPCount is a named count.
type BGPCount struct {
	What string `json:"what"`
	N    int    `json:"n"`
}

// BGPRoutes is what OpBGPRoutes reports for one neighbor.
type BGPRoutes struct {
	VirtualRouter string     `json:"virtual_router"`
	Neighbor      string     `json:"neighbor"`
	RouteMapIn    string     `json:"route_map_in"`
	RouteMapOut   string     `json:"route_map_out"`
	Received      []BGPRoute `json:"received"`
	Sent          []BGPRoute `json:"sent"`
	Refused       int        `json:"refused"`
	RefusedKnown  bool       `json:"refused_known"`
	// Filtered and Counts: the routing daemon's filtered-routes and
	// prefix-counts reports (D255).
	Filtered []BGPRoute       `json:"filtered"`
	Counts   []BGPPrefixCount `json:"counts"`
}

// BGPPrefixCount is one line of the routing daemon's prefix-counts report.
type BGPPrefixCount struct {
	Family string `json:"family"`
	What   string `json:"what"`
	N      int    `json:"n"`
}

// BGPRoute is one route of BGPRoutes. LocalPref and Metric are -1 when
// not set.
type BGPRoute struct {
	Prefix    string `json:"prefix"`
	NextHop   string `json:"next_hop"`
	ASPath    string `json:"as_path"`
	LocalPref int    `json:"local_pref"`
	Metric    int    `json:"metric"`
	Accepted  bool   `json:"accepted"`
	Best      bool   `json:"best"`
	Loop      bool   `json:"loop"`
}

// BFDPeer is one BFD session as OpStatus reports it.
type BFDPeer struct {
	VirtualRouter string   `json:"virtual_router"`
	Peer          string   `json:"peer"`
	Local         string   `json:"local"`
	Interface     string   `json:"interface"`
	State         string   `json:"state"`
	Detail        string   `json:"detail"`
	Since         string   `json:"since"`
	For           []string `json:"for"`
}

// Route is one route as OpRoutes reports it. Instance is a Virtual Router
// or the label of an Outside interface.
type Route struct {
	Instance    string `json:"instance"`
	Destination string `json:"destination"`
	Origin      string `json:"origin"`
	NextHops    []Hop  `json:"next_hops"`
	Distance    int    `json:"distance"`
	Metric      int    `json:"metric"`
	Age         string `json:"age"`
	Used        bool   `json:"used"`
}

// Hop is one next hop of a Route.
type Hop struct {
	Gateway   string `json:"gateway"`
	Interface string `json:"interface"`
	Discard   bool   `json:"discard"`
}

// Overview is the little every page needs: whether changes wait to be
// committed, and how far the gateway's first set-up has come.
type Overview struct {
	Pending bool `json:"pending"`
	// CandidateRevision: every form of the web interface carries it (D363).
	CandidateRevision int `json:"candidate_revision,omitempty"`
	// Mismatch: the configuration belongs to another gateway (SPEC §8.8).
	Mismatch bool `json:"mismatch"`
	// Counted in the candidate configuration, which is what the admin is
	// working on.
	Labels, Outside, Inside, Tunnels, VPNs int
	// Committed is true once a configuration with a VPN Connection is in force.
	Committed bool   `json:"committed"`
	Hostname  string `json:"hostname"`
	Version   string `json:"version"`
	// A commit on trial: seconds left to confirm it, and the time of day
	// at which it is undone.
	ConfirmSeconds int    `json:"confirm_seconds"`
	ConfirmUntil   string `json:"confirm_until"`
	// Updates: what the operating system's package manager says is
	// waiting (D287); nil until it was asked for the first time.
	Updates *Updates `json:"updates,omitempty"`
	// Warnings are what an admin should know before committing the
	// candidate, in words (D205).
	Warnings []string `json:"warnings,omitempty"`
	// Members are the gateways of the cluster, this one first; empty on a
	// gateway by itself.
	Members []Member `json:"members,omitempty"`
	// Watch is what the watchdog did lately and what it could not put
	// right (D315).
	Watch *WatchReport `json:"watch,omitempty"`
	// Backup: the scheduled backups, when they are on (D320).
	Backup *BackupInfo `json:"backup,omitempty"`
	// Expiry is what expires within 30 days or has expired (D317): this
	// gateway's, and the other member's own certificates.
	Expiry []Expiry `json:"expiry,omitempty"`
}

// Revision is a configuration in the history (D318): ID names a kept one
// (when it was replaced); Number is 0 for one kept before numbers were
// noted, and Since then zero too.
type Revision struct {
	ID     string    `json:"id,omitempty"`
	Number int       `json:"number,omitempty"`
	Since  time.Time `json:"since,omitempty"`
	Until  time.Time `json:"until,omitempty"`
	By     string    `json:"by,omitempty"`
}

// BackupInfo is this gateway's side of the scheduled backups (D320): its
// public key, what the last backups did, and, from a scan, the server's
// keys.
type BackupInfo struct {
	PublicKey string          `json:"public_key,omitempty"`
	Attempt   time.Time       `json:"attempt,omitempty"`
	Success   time.Time       `json:"success,omitempty"`
	File      string          `json:"file,omitempty"`
	Error     string          `json:"error,omitempty"`
	HostKeys  []BackupHostKey `json:"host_keys,omitempty"`
}

// BackupHostKey is a key of the backup server, with its fingerprint.
type BackupHostKey struct {
	Line        string `json:"line"`
	Fingerprint string `json:"fingerprint"`
}

// Expiry is a certificate, CA or CRL that expires soon or has expired
// (D317). Kind is in words ("certificate", "trusted CA", "CRL of trusted
// CA", "gateway certificate", "web certificate", ...); Name is the PKI's
// name, empty for the gateway's own; Member names the other cluster
// member when it is that member's own.
type Expiry struct {
	Kind    string    `json:"kind"`
	Name    string    `json:"name,omitempty"`
	Member  string    `json:"member,omitempty"`
	At      time.Time `json:"at"`
	Expired bool      `json:"expired,omitempty"`
}

// WatchReport is the watchdog's report for the Overview.
type WatchReport struct {
	// Running: the watchdog wrote its status in the last two minutes.
	Running bool `json:"running"`
	// Events of the last day, the newest first, at most ten.
	Events   []WatchEvent   `json:"events,omitempty"`
	Problems []WatchProblem `json:"problems,omitempty"`
}

// WatchEvent is one thing the watchdog did.
type WatchEvent struct {
	At   time.Time `json:"at"`
	What string    `json:"what"`
	Did  string    `json:"did"`
	Why  string    `json:"why"`
}

// WatchProblem is something the watchdog found and left to an admin.
type WatchProblem struct {
	What  string    `json:"what"`
	Text  string    `json:"text"`
	Since time.Time `json:"since"`
}

// Member is a gateway of the cluster this gateway is in.
type Member struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
	Own  bool   `json:"own,omitempty"`
}

// Kinds of PKI item.
const (
	PKIKindCA      = "ca"      // a CA of this gateway: it can issue
	PKIKindTrusted = "trusted" // a CA whose certificates are accepted from peers
	PKIKindCert    = "cert"    // a certificate of this gateway, with its key
	PKIKindPeer    = "peer"    // a peer's own certificate, to pin
)

// PKIItem is one entry of the PKI as OpPKI's list reports it.
type PKIItem struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Subject  string `json:"subject"`
	NotAfter string `json:"not_after"` // YYYY-MM-DD
	// KeyType names the certificate's key: "ECDSA P-384", "ML-DSA-87" (D345).
	KeyType string `json:"key_type,omitempty"`
	// Web names the web interfaces this certificate serves, each with
	// which of its two ("roswell-gw1 (ML-DSA)"); WebWarning is the
	// warning for a certificate chosen there: a CA on ECDSA P-256 above
	// it (D346).
	Web        []string `json:"web,omitempty"`
	WebWarning string   `json:"web_warning,omitempty"`
	Names      []string `json:"names,omitempty"`
	Issued     int      `json:"issued,omitempty"`
	CRLUntil   string   `json:"crl_until,omitempty"`
	// Own: a trusted CA that is the trusted copy of one of the gateway's
	// own, whose revocation list the gateway signs itself (D361).
	Own bool `json:"own,omitempty"`
	// Certs are the certificates a CA of this gateway issued (D323).
	Certs []PKIIssued `json:"certs,omitempty"`
}

// PKIIssued is one certificate a CA of this gateway issued: for this
// gateway, or signed from a peer's request (Signed).
type PKIIssued struct {
	Serial   string `json:"serial"`
	Name     string `json:"name"`
	Subject  string `json:"subject"`
	NotAfter string `json:"not_after"` // YYYY-MM-DD
	Signed   bool   `json:"signed,omitempty"`
	Revoked  bool   `json:"revoked,omitempty"`
}

// Port is one Ethernet interface as OpPorts reports it.
type Port struct {
	Device    string   `json:"device"`
	MAC       string   `json:"mac"`
	Link      bool     `json:"link"`
	Label     string   `json:"label,omitempty"`
	Instance  string   `json:"instance"`
	Addresses []string `json:"addresses,omitempty"`
	// Parent and VLAN are set on a VLAN sub-interface (D189).
	Parent string `json:"parent,omitempty"`
	VLAN   int    `json:"vlan,omitempty"`
	// Speed in Mbit/s and Duplex ("full", "half", "unknown") as the card
	// says them; 0 and "" when it does not (D247).
	Speed  int    `json:"speed,omitempty"`
	Duplex string `json:"duplex,omitempty"`
}

// Failover is what OpFailover reports (D248).
type Failover struct {
	// Role: "active" (this member holds the cluster addresses), "standby",
	// "idle" (configured, and nothing moves them), or "" when there is none.
	Role string `json:"role"`
	// Addresses: each cluster address, with its interface.
	Addresses []ClusterAddress `json:"addresses"`
	// Tunnels are the names of the Failover VPN Connections.
	Tunnels []string `json:"tunnels"`
}

// ClusterAddress is one cluster address of the running configuration.
type ClusterAddress struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
}

// LLDPNeighbor is a device heard over LLDP on one of the gateway's
// interfaces (D247).
type LLDPNeighbor struct {
	Device       string   `json:"device"` // this gateway's interface
	Label        string   `json:"label"`
	Name         string   `json:"name"` // the neighbor's system name
	Description  string   `json:"description"`
	ChassisID    string   `json:"chassis_id"`
	PortID       string   `json:"port_id"`
	PortDescr    string   `json:"port_description"`
	Management   []string `json:"management"`
	Capabilities []string `json:"capabilities"` // the ones it has switched on
	VLAN         string   `json:"vlan"`
	Age          string   `json:"age"`
}

// Troubleshooting tools (DiagRequest.Tool, D261).
const (
	DiagChoices       = "choices"        // what there is to choose from: routing instances, interfaces, VPN Connections
	DiagPing          = "ping"           // Instance, Target, Source, Count, Size, NoFragment
	DiagTraceroute    = "traceroute"     // Instance, Target, Source, ICMP
	DiagNeighbors     = "neighbors"      // the ARP and neighbor discovery table
	DiagRoute         = "route"          // Instance, Target, Source: the route a packet would take
	DiagCounters      = "counters"       // the interfaces with their counters
	DiagIKELog        = "ike-log"        // VPN, Lines, Contains, All; or Interface (an Outside label) for its whole log
	DiagAuditLog      = "audit-log"      // Lines, Contains: the audit record (D319)
	DiagSystemLog     = "system-log"     // Lines, Contains: the gateway's services, the audit record left out (D319)
	DiagCapture       = "capture"        // Interface, Filter, Packets, Seconds
	DiagCaptureLast   = "capture-last"   // the capture that is kept, if any
	DiagCaptureFile   = "capture-file"   // the same, with the file in Response.Data
	DiagCaptureDelete = "capture-delete" // remove it
)

// DiagManagement names the default routing instance, where management is.
const DiagManagement = "Management"

// Limits of the tools.
const (
	DiagMaxCount   = 20
	DiagMaxSize    = 65507
	DiagMaxPackets = 1000
	DiagMaxSeconds = 60
	DiagMaxLines   = 2000
	DiagTextShown  = 200 // packets of a capture decoded for the page
)

// DiagRequest asks for one troubleshooting tool.
type DiagRequest struct {
	Tool string `json:"tool"`
	// Instance: DiagManagement, a Virtual Router's name, or the label of
	// an Outside interface (which is a routing instance by itself).
	Instance   string `json:"instance,omitempty"`
	Target     string `json:"target,omitempty"`
	Source     string `json:"source,omitempty"`
	Count      int    `json:"count,omitempty"`
	Size       int    `json:"size,omitempty"`
	NoFragment bool   `json:"no_fragment,omitempty"`
	ICMP       bool   `json:"icmp,omitempty"`
	Interface  string `json:"interface,omitempty"` // a label
	Filter     string `json:"filter,omitempty"`
	Packets    int    `json:"packets,omitempty"`
	Seconds    int    `json:"seconds,omitempty"`
	VPN        string `json:"vpn,omitempty"`
	Lines      int    `json:"lines,omitempty"`
	Contains   string `json:"contains,omitempty"`
	// All: the IKE log of the whole Outside interface, not only the lines of the VPN Connection.
	All bool `json:"all,omitempty"`
	// Superuser: a superuser asks, or root. Only they capture on a
	// management interface (D363): set by the API server and by vgwd.
	Superuser bool `json:"superuser,omitempty"`
}

// Diag is what a troubleshooting tool answers.
type Diag struct {
	// Command is the tool as it was run, Output what it wrote.
	Command string `json:"command,omitempty"`
	Output  string `json:"output,omitempty"`
	// Resolved says which address a host name gave ("example.com is 192.0.2.1").
	Resolved string `json:"resolved,omitempty"`
	// Choices.
	Instances  []string        `json:"instances,omitempty"`
	Interfaces []DiagInterface `json:"interfaces,omitempty"`
	VPNs       []string        `json:"vpns,omitempty"`

	Neighbors []DiagNeighbor   `json:"neighbors,omitempty"`
	Counters  []DiagCounter    `json:"counters,omitempty"`
	Route     *DiagRouteAnswer `json:"route,omitempty"`
	Capture   *DiagCaptureNote `json:"capture,omitempty"`
}

// DiagInterface is an interface a tool can be pointed at.
type DiagInterface struct {
	Label    string `json:"label"`
	Device   string `json:"device"`
	Instance string `json:"instance"` // as the pages name it
}

// DiagNeighbor is a line of the ARP (IPv4) or neighbor discovery (IPv6) table.
type DiagNeighbor struct {
	Address  string `json:"address"`
	IPv6     bool   `json:"ipv6"`
	MAC      string `json:"mac"`
	State    string `json:"state"`
	Device   string `json:"device"`
	Label    string `json:"label"`
	Instance string `json:"instance"`
}

// DiagCounter is an interface with the kernel's counters.
type DiagCounter struct {
	Device    string `json:"device"`
	Label     string `json:"label"`
	Instance  string `json:"instance"`
	State     string `json:"state"` // the kernel's operating state: UP, DOWN, UNKNOWN, ...
	MTU       int    `json:"mtu"`
	RxPackets uint64 `json:"rx_packets"`
	RxBytes   uint64 `json:"rx_bytes"`
	RxErrors  uint64 `json:"rx_errors"`
	RxDropped uint64 `json:"rx_dropped"`
	TxPackets uint64 `json:"tx_packets"`
	TxBytes   uint64 `json:"tx_bytes"`
	TxErrors  uint64 `json:"tx_errors"`
	TxDropped uint64 `json:"tx_dropped"`
}

// DiagRouteAnswer is the kernel's answer to: which way would a packet go?
type DiagRouteAnswer struct {
	Instance    string `json:"instance"`
	Destination string `json:"destination"`
	// Type is set when the route does not forward: unreachable, blackhole, local, ...
	Type    string `json:"type,omitempty"`
	Gateway string `json:"gateway,omitempty"` // the next hop; none when the destination is on the link
	Device  string `json:"device,omitempty"`
	Label   string `json:"label,omitempty"`
	Source  string `json:"source,omitempty"` // the address the gateway itself would send from
}

// DiagCaptureNote describes the packet capture that is kept.
type DiagCaptureNote struct {
	Interface string `json:"interface"`
	Device    string `json:"device"`
	Filter    string `json:"filter"`
	When      string `json:"when"` // RFC 3339
	Bytes     int    `json:"bytes"`
	// Said is what the tool reported (packets captured, dropped).
	Said string `json:"said"`
	// Management: it was made on a management interface, and is for
	// superusers (D363).
	Management bool `json:"management,omitempty"`
	// Text is the first packets, decoded; More says there are further ones in the file.
	Text string `json:"text"`
	More bool   `json:"more"`
}

// Call sends one request to the socket and returns the answer.
func Call(socket string, req Request, timeout time.Duration) (*Response, error) {
	// The whole call is bounded by timeout: the shell's completion waits
	// a second at most (D337).
	conn, err := net.DialTimeout("unix", socket, min(5*time.Second, timeout))
	if err != nil {
		return nil, fmt.Errorf("cannot connect to vgwd. Make sure that vgwd runs and that you are root: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return exchange(conn, req)
}

// CallWithin is Call ended when the time is up, the connection included:
// the watchdog's question to vgwd ends when the watchdog is to decide (D335).
func CallWithin(socket string, req Request, timeout time.Duration) (*Response, error) {
	deadline := time.Now().Add(timeout)
	conn, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return nil, fmt.Errorf("cannot connect to vgwd. Make sure that vgwd runs and that you are root: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	return exchange(conn, req)
}

// exchange sends one request on a connection and reads the answer.
func exchange(conn net.Conn, req Request) (*Response, error) {
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, fmt.Errorf("vgwd did not answer: %w", err)
	}
	return &resp, nil
}

// Serve answers requests on the listener until it is closed. handle is
// called for one request at a time.
func Serve(l net.Listener, allowed func(net.Conn) error, handle func(Request) Response) {
	serve(l, allowed, nil, handle, false)
}

// ServeEach is Serve with every connection answered by itself, so that a
// request that waits (a bundle import waits for the web service to take
// the accounts, and the web service asks on this same socket: D240) does
// not hold the others up. handle must then keep what cannot overlap from
// overlapping itself.
func ServeEach(l net.Listener, allowed func(net.Conn) error, handle func(Request) Response) {
	serve(l, allowed, nil, handle, true)
}

// ServeEachAs is ServeEach that also tells the handler, in Request.Root,
// whether the caller runs as root: uid asks the kernel who it is.
func ServeEachAs(l net.Listener, allowed func(net.Conn) error, uid func(net.Conn) (uint32, error), handle func(Request) Response) {
	serve(l, allowed, uid, handle, true)
}

func serve(l net.Listener, allowed func(net.Conn) error, uid func(net.Conn) (uint32, error), handle func(Request) Response, each bool) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		one := func() {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
			if err := allowed(conn); err != nil {
				_ = json.NewEncoder(conn).Encode(Response{Error: err.Error()})
				return
			}
			var req Request
			dec := json.NewDecoder(conn)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				_ = json.NewEncoder(conn).Encode(Response{Error: "vgwd cannot read the request: " + err.Error()})
				return
			}
			req.Root = false
			if uid != nil {
				if u, err := uid(conn); err == nil && u == 0 {
					req.Root = true
				}
			}
			_ = json.NewEncoder(conn).Encode(handle(req))
		}
		if each {
			go one()
		} else {
			one()
		}
	}
}

// SystemNow is the gateway's management side as the operating system has
// it: what the Management pages show beside what is configured.
type SystemNow struct {
	Hostname string `json:"hostname"`
	// Domain is the domain of the full name in /etc/hosts (D376); empty
	// without one.
	Domain    string        `json:"domain"`
	Device    string        `json:"device"`
	Addresses []string      `json:"addresses"`
	Gateways  []string      `json:"gateways"`
	Routes    []SystemRoute `json:"routes"`
	DNS       []string      `json:"dns"`
	Search    []string      `json:"search"`
	// What chrony does now (D372): whether it answered, the address of the
	// time server the clock follows (empty: none), and how many time
	// servers it has. TimeFromSetup are the time servers that the setup
	// wizard of an earlier release set, while they stay in use.
	TimeKnown     bool     `json:"time_known"`
	TimeFollows   string   `json:"time_follows"`
	TimeSources   int      `json:"time_sources"`
	TimeFromSetup []string `json:"time_from_setup,omitempty"`
	// The time zone that the system has now, and the zones that it knows
	// (D389).
	TimeZone  string   `json:"time_zone"`
	TimeZones []string `json:"time_zones,omitempty"`
}

// SystemRoute is a static route of the management side.
type SystemRoute struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
}

// MemberStatus is one member's status as it is told to the other member
// of a cluster, for an admin who looks at it from there (SPEC §8.2). It is
// asked for when it is wanted and kept nowhere.
type MemberStatus struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Status  Response `json:"status"` // the answer to OpStatus there
	Ports   []Port   `json:"ports"`
	// Filled in by the member that asked: how old this is, in seconds.
	Age int `json:"age"`
}

// WhichPeer in a status request asks for the other member's status.
const WhichPeer = "peer"

// AccountsReport is what the API server says about the admin accounts.
type AccountsReport struct {
	// Data is every account as the other member takes it; Count how many.
	Data  []byte `json:"data"`
	Count int    `json:"count"`
	// Keys is the SSH keys of the accounts (D362), beside Data, whose form
	// a member of a release before 1.12 must be able to take.
	Keys []byte `json:"keys,omitempty"`
	// Adopted names the accounts whose AccountsReply.HomeKeys were stored.
	Adopted []string `json:"adopted,omitempty"`
	// Took answers an AccountsReply.Take: the revision that was handed
	// over, and why it was not taken, if it was not.
	Took      int    `json:"took,omitempty"`
	TookError string `json:"took_error,omitempty"`
	// UsedCodes are the codes of second factors used lately, for the other
	// member (D363).
	UsedCodes []UsedCode `json:"used_codes,omitempty"`
}

// UsedCode says that the codes of an account's second factor are used up to
// a time step. OpAccounts with Sub UsedCodes answers with those that were
// used on the other member, as JSON in Text, and waits for nothing: the API
// server asks before it checks a code.
//
// With As it is no code: the directory let the admin of the account in by
// that name, in that time step (D364). It goes the same way.
type UsedCode struct {
	Name string `json:"name"`
	As   string `json:"as,omitempty"`
	Step int64  `json:"step"`
}

const UsedCodes = "used-codes"

// AccountsReply is the answer: accounts to take in place of its own, if
// the other member sent some.
type AccountsReply struct {
	Take     []byte `json:"take,omitempty"`
	Revision int    `json:"revision,omitempty"`
	// WithKeys: TakeKeys are the SSH keys of those accounts, in place of
	// all that are here, or, with Merge, beside them. Without it the
	// accounts come from a member that knows no keys.
	WithKeys bool   `json:"with_keys,omitempty"`
	TakeKeys []byte `json:"take_keys,omitempty"`
	Merge    bool   `json:"merge,omitempty"`
	// HomeKeys are keys found in the home directories of Linux accounts
	// that come under the gateway's rules now, by account: to be stored as
	// keys of the gateway's accounts of those names (D362).
	HomeKeys map[string][]string `json:"home_keys,omitempty"`
	// LoginsReady: what the accounts and their keys allow over SSH is in
	// force, as of the last report.
	LoginsReady bool `json:"logins_ready,omitempty"`
	// KeysUnread is why sshd takes none of the gateway's keys now, though
	// they are in force (D366); "" when nothing keeps it from them.
	KeysUnread string `json:"keys_unread,omitempty"`
	// Clustered tells the API server whether anybody listens.
	Clustered bool `json:"clustered"`
}

// OSPFStatus is what OpOSPFStatus reports (D232): OSPF of one Virtual
// Router as the routing daemon runs it, OSPFv2 and OSPFv3 together. Version
// is 2 or 3 throughout.
type OSPFStatus struct {
	VirtualRouter string           `json:"virtual_router"`
	Running       bool             `json:"running"`
	Instances     []OSPFInstance   `json:"instances"`
	Areas         []OSPFAreaStatus `json:"areas"`
	Neighbors     []OSPFPeer       `json:"neighbors"`
	Interfaces    []OSPFIfStatus   `json:"interfaces"`
	Routes        []OSPFRoute      `json:"routes"`
	LSAs          []OSPFLSA        `json:"lsas"`
}

// OSPFInstance is one version of OSPF in the Virtual Router.
type OSPFInstance struct {
	Version  int    `json:"version"`
	RouterID string `json:"router_id"`
	SPFAgo   string `json:"spf_ago"` // since the last SPF run
	ASBR     bool   `json:"asbr"`
	External int    `json:"external_lsas"`
}

// OSPFAreaStatus is one area of one version.
type OSPFAreaStatus struct {
	Version    int    `json:"version"`
	Area       string `json:"area"`
	Kind       string `json:"kind"` // backbone, normal, stub, NSSA
	Interfaces int    `json:"interfaces"`
	Full       int    `json:"full_neighbors"`
	LSAs       int    `json:"lsas"`
	SPFRuns    int    `json:"spf_runs"`
}

// OSPFPeer is one neighbor in full.
type OSPFPeer struct {
	Version   int    `json:"version"`
	RouterID  string `json:"router_id"`
	Address   string `json:"address"`
	Interface string `json:"interface"`
	Area      string `json:"area"`
	State     string `json:"state"`  // up, connecting, down
	Detail    string `json:"detail"` // the routing daemon's word: Full, ExStart, ...
	Role      string `json:"role"`   // DR, Backup, DROther
	Priority  int    `json:"priority"`
	DeadIn    int    `json:"dead_in"` // seconds until it is declared dead
	Since     string `json:"since"`
	Changes   int    `json:"changes"`
	BFD       string `json:"bfd"`
}

// OSPFIfStatus is one interface in OSPF.
type OSPFIfStatus struct {
	Version   int    `json:"version"`
	Name      string `json:"name"`
	Area      string `json:"area"`
	Address   string `json:"address"`
	Up        bool   `json:"up"`
	State     string `json:"state"` // DR, Backup, DROther, Point-To-Point, ...
	Network   string `json:"network"`
	Cost      int    `json:"cost"`
	Priority  int    `json:"priority"`
	Hello     int    `json:"hello"`
	Dead      int    `json:"dead"`
	Passive   bool   `json:"passive"`
	Neighbors int    `json:"neighbors"`
	Adjacent  int    `json:"adjacent"`
}

// OSPFRoute is one route OSPF computed.
type OSPFRoute struct {
	Version     int    `json:"version"`
	Destination string `json:"destination"`
	Kind        string `json:"kind"` // intra-area, inter-area, external type 1, external type 2, router
	Cost        int    `json:"cost"`
	Area        string `json:"area"`
	NextHop     string `json:"next_hop"`
	Interface   string `json:"interface"`
}

// OSPFLSA is one entry of the link-state database.
type OSPFLSA struct {
	Version   int    `json:"version"`
	Scope     string `json:"scope"` // an area, "AS", or an interface
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	AdvRouter string `json:"adv_router"`
	Age       int    `json:"age"`
	Sequence  string `json:"sequence"`
	Detail    string `json:"detail"`
}

// Mismatch is what OpMismatch reports (SPEC §8.8, D237). Mismatch is true
// when the configuration holds what belongs to a gateway that is not a
// member, and nothing of this gateway; Warning when it holds such a
// gateway beside this one's own values.
type Mismatch struct {
	Mismatch bool              `json:"mismatch"`
	Warning  bool              `json:"warning"`
	UUID     string            `json:"uuid"` // this gateway
	Hostname string            `json:"hostname"`
	Gateways []MismatchGateway `json:"gateways"`
}

// MismatchGateway is a gateway of the configuration that is no member.
type MismatchGateway struct {
	UUID             string   `json:"uuid"`
	Name             string   `json:"name"`
	Hostname         string   `json:"hostname"`
	Management       []string `json:"management"`
	Interfaces       []string `json:"interfaces"`
	TunnelInterfaces []string `json:"tunnel_interfaces"`
	VirtualRouters   []string `json:"virtual_routers"`
	VPNConnections   []string `json:"vpn_connections"`
}

// AdminAuth is what the process that checks logins needs to ask a
// directory (OpAdminAuth, D279): the settings of the configuration, with
// the trusted CA's certificate in place of its name.
type AdminAuth struct {
	LDAP   *LDAPAuth   `json:"ldap,omitempty"`
	RADIUS *RADIUSAuth `json:"radius,omitempty"`
	TACACS *TACACSAuth `json:"tacacs,omitempty"`
}

// TACACSAuth is the TACACS+ servers of AdminAuth (D299).
type TACACSAuth struct {
	Enabled        bool         `json:"enabled"`
	Servers        []string     `json:"servers"` // host:port
	Secret         string       `json:"secret,omitempty"`
	Service        string       `json:"service"`
	RoleAttribute  string       `json:"role_attribute"`
	NoSecondFactor bool         `json:"no_second_factor,omitempty"`
	Accounting     bool         `json:"accounting,omitempty"`
	Roles          []RADIUSRole `json:"roles"`
}

// RADIUSAuth is the RADIUS servers of AdminAuth (D281).
type RADIUSAuth struct {
	Enabled        bool         `json:"enabled"`
	Servers        []string     `json:"servers"` // host:port
	Secret         string       `json:"secret,omitempty"`
	RoleAttribute  string       `json:"role_attribute"`
	NoSecondFactor bool         `json:"no_second_factor,omitempty"`
	Roles          []RADIUSRole `json:"roles"`
	// NAS names this gateway to the server.
	NAS string `json:"nas,omitempty"`
}

// RADIUSRole gives the admins with one value of the role attribute a role.
type RADIUSRole struct {
	Value string `json:"value"`
	Role  string `json:"role"`
}

// LDAPAuth is the directory of AdminAuth.
type LDAPAuth struct {
	Enabled        bool       `json:"enabled"`
	Servers        []string   `json:"servers"`
	StartTLS       bool       `json:"starttls,omitempty"`
	CA             []byte     `json:"ca,omitempty"`
	BindDN         string     `json:"bind_dn,omitempty"`
	BindPassword   string     `json:"bind_password,omitempty"`
	BaseDN         string     `json:"base_dn"`
	LoginAttribute string     `json:"login_attribute"`
	NoSecondFactor bool       `json:"no_second_factor,omitempty"`
	NestedGroups   bool       `json:"nested_groups,omitempty"`
	Roles          []LDAPRole `json:"roles"`
}

// LDAPRole gives the members of a group a role.
type LDAPRole struct {
	Group string `json:"group"`
	Role  string `json:"role"`
}

// Updates is the operating system's updates that wait to be installed
// (D287). The product installs none: an admin does, on the gateway.
type Updates struct {
	Checked  int64    `json:"checked"` // when the package lists were last refreshed, 0: never with success
	Total    int      `json:"total"`
	Security int      `json:"security"`
	Packages []string `json:"packages,omitempty"`
	Reboot   bool     `json:"reboot,omitempty"`
	Problem  string   `json:"problem,omitempty"`
	// What vgwd installs (D374): its last run, what the schedule or the
	// order in the cluster did last, a check of the lists that runs now,
	// the next set time of the schedule (Unix seconds), the order in a
	// cluster in a sentence, and what the other member said.
	Run      *osupdate.Run `json:"run,omitempty"`
	Note     string        `json:"note,omitempty"`
	Checking bool          `json:"checking,omitempty"`
	Next     int64         `json:"next,omitempty"`
	Order    string        `json:"order,omitempty"`
	Peer     *PeerUpdates  `json:"peer,omitempty"`
}

// PeerUpdates is the other member's updates, as it said them at its last
// visit (Seen, Unix seconds). Member is nil for a release before D374.
type PeerUpdates struct {
	Name   string           `json:"name"`
	Seen   int64            `json:"seen,omitempty"`
	Member *osupdate.Member `json:"member,omitempty"`
}
