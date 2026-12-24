// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package cluster is the cluster channel between the two members of a
// cluster (SPEC §8.3) and the handshake by which a cluster is formed
// (SPEC §8.4): unicast TCP on the management network, TLS 1.3, and after
// the join mutual TLS with certificates of the cluster's own CA.
//
// The code here runs in an unprivileged process. Everything that needs a
// secret the process must not hold (the one-time password, the CA's key,
// the gateway's identity files) is asked of Root, which vgwd answers.
package cluster

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"roswell-vpn-gateway/internal/osupdate"
	"roswell-vpn-gateway/internal/pkisync"
)

// Port is the cluster channel's own TCP port (D30).
const Port = 12001

// Channel is the version of the cluster channel's messages. Two gateways
// talk only when it is the same on both.
const Channel = 1

// Cluster modes (SPEC §8.4).
const (
	ModeDisabled  = "disabled"   // the default: no service, the port closed
	ModeEstablish = "establish"  // waiting for the new member to join
	ModeNewMember = "new-member" // joining an established gateway
	ModeClustered = "clustered"  // a member of a cluster
)

// Limits of the join (D68).
const (
	EnrolTime = 15 * time.Minute
	// EnrolAttempts is how many wrong one-time passwords one address may
	// try, EnrolNetwork how many those of an IPv6 /64 together, which one
	// host may have all (D364), and EnrolTotal how many all of them: the join
	// then ends.
	// The port is open to the whole management network, and whoever is there
	// must not be able to end it with a few messages (D363).
	EnrolAttempts = 5
	EnrolNetwork  = 25
	EnrolTotal    = 100
	// CAKeyWindow is how long after an enrolment the new member can be
	// given the CA's key (D293).
	CAKeyWindow = time.Hour
	// MinPassword and MaxPassword are the least and the greatest length of
	// the one-time password, in characters (user decision, D163). It
	// exists for one join only: it is kept in memory and gone when the
	// join is over, succeeded or not.
	MinPassword = 8
	MaxPassword = 32
)

// Member is one gateway of a cluster as the other knows it.
type Member struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
	// Addresses are its management addresses, IPv4 and IPv6.
	Addresses []string `json:"addresses"`
}

// State is this gateway's part in a cluster. It is local to the gateway
// and never synchronised.
type State struct {
	Mode string  `json:"mode"`
	Peer *Member `json:"peer,omitempty"`
	// JoinAddress is the established gateway's address the admin typed,
	// while the mode is new-member, and JoinCode the fingerprint of its
	// certificate the admin typed with it (D294).
	JoinAddress string `json:"join_address,omitempty"`
	JoinCode    string `json:"join_code,omitempty"`
	// Established is true on the gateway the cluster was formed on: it is
	// the one that gives the other the CA's key.
	Established bool `json:"established,omitempty"`
	// Until is when an enrolment that is open ends, in Unix seconds.
	Until int64 `json:"until,omitempty"`
	// CAKeyUntil is until when, in Unix seconds, the established gateway
	// gives the cluster CA's key to the cluster channel's process, to
	// send it to the new member (D293): CAKeyWindow after the
	// enrolment. Afterwards the process, which holds no secret of the
	// cluster, cannot have the key at all.
	CAKeyUntil int64 `json:"ca_key_until,omitempty"`
	// LastError says in words why the last join did not succeed.
	LastError string `json:"last_error,omitempty"`
	// Rehome is true while the cluster port is open to the whole
	// management network, after "vgw rehome", until the other member is
	// reached again (SPEC §8.6, D238).
	Rehome bool `json:"rehome,omitempty"`
	// NewCA is true from leaving a cluster until the gateway has the
	// ClusterCA of its own that this takes (D361, D365). An earlier
	// release passes it by.
	NewCA bool `json:"new_ca,omitempty"`
}

const stateFile = "cluster.json"

// LoadState reads the state; a gateway that never had one is disabled.
func LoadState(stateDir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return &State{Mode: ModeDisabled}, nil
	}
	if err != nil {
		return nil, err
	}
	s := &State{}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("%s: %w", stateFile, err)
	}
	switch s.Mode {
	case ModeDisabled, ModeEstablish, ModeNewMember, ModeClustered:
	default:
		return nil, fmt.Errorf("%s: unknown cluster mode %q", stateFile, s.Mode)
	}
	return s, nil
}

// SaveState writes the state for root alone.
func SaveState(stateDir string, s *State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(stateDir, stateFile+".new")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(stateDir, stateFile))
}

// Info is what a gateway says about itself on the channel.
type Info struct {
	Release  string `json:"release"`
	FIPS     bool   `json:"fips"`
	Me       Member `json:"me"`
	HasCAKey bool   `json:"has_ca_key"`
	// Config is the state of its running configuration.
	Config ConfigState `json:"config"`
	// PKI is the state of its PKI, in the same terms.
	PKI ConfigState `json:"pki"`
	// Accounts is the state of its admin accounts; absent while the
	// process that holds them has not said what they are.
	Accounts *ConfigState `json:"accounts,omitempty"`
	// AccountsKeys is the state of the accounts with their SSH keys (D362).
	// A member of a release before 1.12 says none and passes this by: the
	// accounts then go by Accounts, without the keys.
	AccountsKeys *ConfigState `json:"accounts_keys,omitempty"`
	// UsedCodes: it takes the message that a code of a second factor was
	// used on the other member (D363). One of a release before 1.12 does
	// not say so, and is sent none.
	UsedCodes bool `json:"used_codes,omitempty"`
	// Labels are its Outside and Inside labels: the device each is on and
	// when it was given or cleared. The other member gives the same labels
	// to its interfaces of the same name (D197).
	Labels map[string]LabelRec `json:"labels,omitempty"`
	// VLANs are the VLANs it has made on its Ethernet interfaces, in the
	// same terms; the other member makes the same ones (D199).
	VLANs map[string]VLANRec `json:"vlans,omitempty"`
	// Updates: its updates of the operating system and its last run
	// (D374), by which the members take updates one after the other. A
	// member of a release before 1.13 says none and passes this by.
	Updates *osupdate.Member `json:"updates,omitempty"`
}

// VLANRec is one VLAN as a member tells it (localstate.VLANRec).
type VLANRec struct {
	Parent string `json:"parent"`
	Label  string `json:"label,omitempty"`
	ID     int    `json:"id"`
	At     int64  `json:"at"`
	Gone   bool   `json:"gone,omitempty"`
}

// LabelRec is one label as a member tells it (localstate.LabelRec).
type LabelRec struct {
	Device string `json:"device,omitempty"`
	At     int64  `json:"at"`
	Gone   bool   `json:"gone,omitempty"`
}

// ConfigState is what a member says about its running configuration, by
// which the two find out whether they hold the same and, if not, who is to
// send (SPEC §8.2).
type ConfigState struct {
	Revision int    `json:"revision"`
	Hash     string `json:"hash"`
	// Synced is the hash when the two last held the same; a member whose
	// Hash differs from it has committed since.
	Synced string `json:"synced"`
	// Adopt: this member takes the other's configuration in place of its
	// own (a new member; or its admin chose the other's after the two had
	// parted). Force: its admin chose this member's.
	Adopt bool `json:"adopt,omitempty"`
	Force bool `json:"force,omitempty"`
}

// What a member does about the configuration when it visits the other.
const (
	ActNone     = "in-step"  // both hold the same
	ActPush     = "push"     // this member sends its configuration
	ActWait     = "wait"     // the other member is the one to send
	ActConflict = "conflict" // both committed since they last held the same
)

// SyncAction says what this member does, from the two states. Nothing is
// merged: when both have committed since they last held the same, an admin
// chooses which configuration stays (D68).
func SyncAction(me, peer ConfigState) string {
	meChanged, peerChanged := me.Hash != me.Synced, peer.Hash != peer.Synced
	switch {
	case me.Hash == peer.Hash:
		return ActNone
	case me.Adopt:
		return ActWait
	case peer.Adopt:
		return ActPush
	case me.Force:
		return ActPush
	case peer.Force:
		return ActWait
	case meChanged && !peerChanged:
		return ActPush
	case !meChanged && peerChanged:
		return ActWait
	}
	return ActConflict
}

// Bundle is a running configuration on its way to the other member.
type Bundle struct {
	Revision int    `json:"revision"`
	Force    bool   `json:"force,omitempty"`
	Text     []byte `json:"text"`
	// By is who made it running on the sending member (D318).
	By string `json:"by,omitempty"`
}

// PKIBundle is a member's whole PKI on its way to the other: every file
// below the PKI directory, private keys included (SPEC §8.2).
type PKIBundle struct {
	Revision int               `json:"revision"`
	Force    bool              `json:"force,omitempty"`
	Files    map[string][]byte `json:"files"`
}

// AccountsBundle is a member's admin accounts on their way to the other:
// passwords as stored and second factors (SPEC §8.2). The channel does not
// read them.
type AccountsBundle struct {
	Revision int    `json:"revision"`
	Force    bool   `json:"force,omitempty"`
	Data     []byte `json:"data"`
	// WithKeys: Keys are the SSH keys of those accounts, and Revision
	// counts both (D362). Merge: the keys of both members are put together
	// (AccountsAction), and the accounts alone are judged; Force is about the
	// whole, ForceAccounts about those. Synced is what the sender recorded
	// when the two last held the same, SyncedAccounts that of the accounts
	// alone.
	WithKeys       bool   `json:"with_keys,omitempty"`
	Keys           []byte `json:"keys,omitempty"`
	Merge          bool   `json:"merge,omitempty"`
	ForceAccounts  bool   `json:"force_accounts,omitempty"`
	Synced         string `json:"synced,omitempty"`
	SyncedAccounts string `json:"synced_accounts,omitempty"`
}

// Hash is what the two members compare the accounts by.
func (b AccountsBundle) Hash() string {
	if !b.WithKeys {
		return HashOf(b.Data)
	}
	return AccountsKeysHash(b.Data, b.Keys)
}

// AccountsKeysHash is the hash of the accounts with their SSH keys.
func AccountsKeysHash(accounts, keys []byte) string {
	return HashOf([]byte(HashOf(accounts) + " " + HashOf(keys)))
}

// heard gives each of two states what the other recorded: a member whose
// visit was cut short may not have heard that both held the same, and the
// other's word is as good (D364). Without it the next change of the other
// would look like one on both.
func heard(me, peer ConfigState) (ConfigState, ConfigState) {
	mine := peer.Synced != "" && peer.Synced == me.Hash
	theirs := me.Synced != "" && me.Synced == peer.Hash
	// Both: one went back to what it was before. Its number is the higher one.
	if mine && (!theirs || me.Revision < peer.Revision) {
		me.Synced = me.Hash
	}
	if theirs && (!mine || peer.Revision < me.Revision) {
		peer.Synced = peer.Hash
	}
	return me, peer
}

// plainAction is SyncAction for the accounts alone. Where neither member
// counts as changed and they differ all the same, one went back to what it
// was, and the other does not know: the higher number is the later one.
func plainAction(me, peer ConfigState) string {
	me, peer = heard(me, peer)
	if me.Hash != peer.Hash && me.Synced == me.Hash && peer.Synced == peer.Hash {
		switch {
		case me.Revision > peer.Revision:
			return ActPush
		case me.Revision < peer.Revision:
			return ActWait
		}
	}
	return SyncAction(me, peer)
}

// AccountsAction says what this member does about the accounts, and by
// which state: with the SSH keys when both members know them, else
// without.
//
// Nobody is asked to choose between keys (D364). When one member alone has
// changed since the two last held the same, what it has takes the place of
// the other's. Otherwise, as when the second member was just upgraded, they
// go by their accounts, and the keys of both are put together, which each
// member does in the same way: a key that was removed is known as removed.
func AccountsAction(me, peer Info) (action string, mine, theirs *ConfigState, merge bool) {
	if me.AccountsKeys == nil || peer.AccountsKeys == nil {
		if me.Accounts == nil || peer.Accounts == nil {
			return "", nil, nil, false
		}
		return plainAction(*me.Accounts, *peer.Accounts), me.Accounts, peer.Accounts, false
	}
	mine, theirs = me.AccountsKeys, peer.AccountsKeys
	m, t := heard(*mine, *theirs)
	action = SyncAction(m, t)
	chosen := m.Adopt || t.Adopt || m.Force || t.Force
	one := m.Synced != "" && t.Synced != "" && action != ActConflict
	if action == ActNone || chosen || one || me.Accounts == nil || peer.Accounts == nil {
		return action, mine, theirs, false
	}
	if action = plainAction(*me.Accounts, *peer.Accounts); action == ActNone {
		action = ActPush
	}
	return action, mine, theirs, action == ActPush
}

// Sync is what a visit did about the configuration, the PKI and the accounts.
type Sync struct {
	Action string `json:"action"`
	// Result is what the other member said after taking the configuration
	// (applied there, or why not), when one was sent.
	Result string `json:"result,omitempty"`
	// Revision is the other member's revision.
	Revision int `json:"revision"`
	// The same three for the PKI.
	PKIAction   string `json:"pki_action,omitempty"`
	PKIResult   string `json:"pki_result,omitempty"`
	PKIRevision int    `json:"pki_revision,omitempty"`
	// And for the admin accounts.
	AccountsAction   string `json:"accounts_action,omitempty"`
	AccountsResult   string `json:"accounts_result,omitempty"`
	AccountsRevision int    `json:"accounts_revision,omitempty"`
}

// Root is the privileged side: vgwd on a gateway, a stand-in in tests.
type Root interface {
	// Info describes this gateway.
	Info() (Info, error)
	// Proof makes this gateway's proof that it knows the one-time
	// password, for one TLS session.
	Proof(exporter []byte, serverCert, role string) ([]byte, error)
	// Verify checks the other gateway's proof. On the establishing
	// gateway a wrong proof is counted, and a right one returns the token
	// without which Enrol does nothing. from is the address the proof came
	// from, where it is counted.
	Verify(exporter []byte, serverCert, role string, proof []byte, from string) (token string, err error)
	// Request makes the new member's certificate request.
	Request() (csr []byte, err error)
	// Enrol issues the new member's certificate on the establishing
	// gateway and records the member; it needs the token of Verify.
	Enrol(token string, csr []byte, peer Member) (cert, ca []byte, err error)
	// Install puts the certificate in place on the new member and
	// records the established gateway.
	Install(cert, ca []byte, peer Member) error
	// CAKey returns the cluster CA's key; InstallCAKey stores it.
	CAKey() ([]byte, error)
	InstallCAKey(key []byte) error
	// Seen records whether the other member answered, what it said, and
	// what the visit did about the configuration.
	Seen(ok bool, peer Info, detail string, sync Sync) error
	// ConfigOut returns the running configuration to send, its revision
	// made at least the given number: what replaces the other member's
	// configuration has a number neither of the two has used. ConfigIn takes
	// the other member's and applies it here; it returns what happened in
	// words, or an error when the configuration is not taken. ConfigSynced
	// records that the two now hold the same.
	ConfigOut(atLeast int) (Bundle, error)
	ConfigIn(b Bundle) (result string, err error)
	ConfigSynced(hash string) error
	// The same three for the PKI, which travels whole.
	PKIOut(atLeast int) (PKIBundle, error)
	PKIIn(b PKIBundle) (result string, err error)
	PKISynced(hash string) error
	// And for the admin accounts, with their SSH keys or without.
	AccountsOut(atLeast int, withKeys bool) (AccountsBundle, error)
	AccountsIn(b AccountsBundle) (result string, err error)
	AccountsSynced(hash string, withKeys bool) error
	// StatusOut returns this member's status, for an admin who looks at
	// it from the other member. The channel does not read it.
	StatusOut() ([]byte, error)
	// The pictures of the login page (D241), named by their content:
	// AssetsWanted are the ones this member's configuration names and it
	// does not have, AssetOut gives one to the other member, AssetIn
	// takes one from it.
	AssetsWanted() ([]string, error)
	AssetOut(hash string) ([]byte, error)
	AssetIn(a Asset) error
	// DiagOut runs a troubleshooting tool here for an admin who is on the
	// other member (D264) and returns its answer. The channel reads
	// neither; vgwd checks the request as it checks one of its own.
	DiagOut(request []byte) ([]byte, error)
	// UsedCodesIn takes what codes of second factors were used on the other
	// member (D363): they are good for nothing here either.
	UsedCodesIn(used []UsedCode) error
}

// Asset is a picture of the login page on its way to the other member.
type Asset struct {
	Hash string `json:"hash"`
	Data []byte `json:"data"`
}

// Roles in the join, part of what each proof covers.
const (
	RoleNewMember   = "new-member"
	RoleEstablished = "established"
)

// Proof is the proof of knowing the one-time password for one TLS session:
// an HMAC-SHA-256 keyed with the password over the role, the fingerprint of
// the establishing gateway's certificate and a value unique to the session
// (SPEC §8.4 step 6). The password is never sent.
//
// What it does not do: someone who can put himself between the two
// gateways during the join sees a proof made for his own session and can
// try passwords against it at his leisure. What he could learn that way is
// a password that no longer exists: it is good for one join and 15 minutes
// at most, and is forgotten when the join is over (D163).
func Proof(password string, exporter []byte, serverCert, role string) []byte {
	m := hmac.New(sha256.New, []byte(password))
	m.Write([]byte("roswell cluster join v1\x00" + role + "\x00" + serverCert + "\x00"))
	m.Write(exporter)
	return m.Sum(nil)
}

// PasswordOK says whether a one-time password is of an allowed length,
// and if not, why, in words for the admin.
func PasswordOK(password string) error {
	if n := utf8.RuneCountInString(password); n < MinPassword || n > MaxPassword {
		return fmt.Errorf("the one-time password must have %d to %d characters. This password has %d", MinPassword, MaxPassword, n)
	}
	return nil
}

// SameProof compares two proofs in constant time.
func SameProof(a, b []byte) bool { return hmac.Equal(a, b) }

const exporterLabel = "EXPORTER-roswell-cluster-join"

func exporter(c *tls.Conn) ([]byte, error) {
	st := c.ConnectionState()
	if st.Version != tls.VersionTLS13 {
		return nil, errors.New("the connection is not TLS 1.3")
	}
	return st.ExportKeyingMaterial(exporterLabel, nil, 32)
}

// message is everything that travels on the channel: one JSON object per
// line, of a closed set of kinds.
type message struct {
	Kind string `json:"kind"`
	// hello
	Channel int    `json:"channel,omitempty"`
	Info    *Info  `json:"info,omitempty"`
	Proof   []byte `json:"proof,omitempty"`
	// enrol, enrolled
	CSR  []byte `json:"csr,omitempty"`
	Cert []byte `json:"cert,omitempty"`
	CA   []byte `json:"ca,omitempty"`
	// ca-key
	Key []byte `json:"key,omitempty"`
	// config
	Bundle *Bundle `json:"bundle,omitempty"`
	// pki
	PKI *PKIBundle `json:"pki,omitempty"`
	// accounts
	Accounts *AccountsBundle `json:"accounts,omitempty"`
	// status: the answer, as the member's vgwd made it
	Status []byte `json:"status,omitempty"`
	// asset: asked for by its name, answered with its content
	Asset *Asset `json:"asset,omitempty"`
	// diag: a troubleshooting tool to run, and its answer
	Diag []byte `json:"diag,omitempty"`
	// used-codes
	UsedCodes []UsedCode `json:"used_codes,omitempty"`
	// refused
	Reason string `json:"reason,omitempty"`
}

const (
	kindHello     = "hello"
	kindEnrol     = "enrol"
	kindEnrolled  = "enrolled"
	kindCAKey     = "ca-key"
	kindConfig    = "config"
	kindPKI       = "pki"
	kindAccounts  = "accounts"
	kindStatus    = "status"
	kindAsset     = "asset"
	kindDiag      = "diag"
	kindUsedCodes = "used-codes"
	kindDone      = "done"
	kindRefused   = "refused"

	// A configuration of a large gateway is the one big message.
	maxMessage = 8 << 20
	ioTimeout  = 20 * time.Second
	// Taking a configuration means applying it, which takes its time.
	applyTimeout = 3 * time.Minute
	// A troubleshooting tool runs for a minute at most, and a little more.
	diagTimeout = 2 * time.Minute
)

type link struct {
	conn net.Conn
	dec  *json.Decoder
}

func newLink(c net.Conn) *link {
	_ = c.SetDeadline(time.Now().Add(ioTimeout))
	// The whole conversation is a handful of small messages.
	// A field this release does not know is passed over (D276): the
	// other member may run a later one.
	d := json.NewDecoder(io.LimitReader(c, 4*maxMessage))
	return &link{conn: c, dec: d}
}

func (l *link) send(m message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > maxMessage {
		return errors.New("the message is too large")
	}
	_, err = l.conn.Write(append(b, '\n'))
	return err
}

// read takes the next message, which must be of the wanted kind. A refusal
// from the other side comes back as an error in its words.
func (l *link) read(kind string) (message, error) {
	var m message
	if err := l.dec.Decode(&m); err != nil {
		return m, fmt.Errorf("the other gateway closed the connection, or it sent data that is not a cluster message: %w", err)
	}
	if m.Kind == kindRefused {
		return m, fmt.Errorf("the other gateway refused: %s", m.Reason)
	}
	if m.Kind != kind {
		return m, fmt.Errorf("the other gateway sent %q, but %q was expected", m.Kind, kind)
	}
	return m, nil
}

// refuse tells the other side why, and returns the same as an error.
func (l *link) refuse(format string, a ...any) error {
	reason := fmt.Sprintf(format, a...)
	_ = l.send(message{Kind: kindRefused, Reason: reason})
	return errors.New(reason)
}

// compatible says why two gateways cannot form or keep a cluster, or nil.
// The checks come before anything else is exchanged (SPEC §8.4 step 7).
//
// The software release is not among them (D276): the members of a cluster
// are upgraded one after the other, and talk in between. What a release
// must not change without a new Channel is the meaning of a message; what
// it adds, the other member passes over.
func compatible(channel int, mine, theirs Info) error {
	switch {
	case channel != Channel:
		return fmt.Errorf("the two gateways use different versions of the cluster channel (%d here, %d there). Install the same software release on the two gateways", Channel, channel)
	case mine.FIPS != theirs.FIPS:
		return fmt.Errorf("the FIPS mode is different on the two gateways (%s here, %s there). It must be the same on the two gateways", onOff(mine.FIPS), onOff(theirs.FIPS))
	case mine.Me.UUID == theirs.Me.UUID:
		return errors.New("the two gateways have the same gateway UUID. A gateway cannot make a cluster with itself or with a copy of itself")
	}
	return nil
}

// joinable is compatible for two gateways that form a cluster: they also
// run the same release, because the new member takes over everything the
// other holds.
func joinable(channel int, mine, theirs Info) error {
	if err := compatible(channel, mine, theirs); err != nil {
		return err
	}
	if mine.Release != theirs.Release {
		return fmt.Errorf("the two gateways run different software releases (%s here, %s there). First, install the same release on the two gateways", mine.Release, theirs.Release)
	}
	return nil
}

// notTaken is what a visit reports when the other member would not take
// what it was sent. Between two releases the likely reason is a setting
// only the newer one knows, and the answer to it is to upgrade.
func notTaken(me, peer Info, reason string) string {
	// The result of a visit that starts with "applied" or "taken" counts
	// as taken (here, in vgw and on the Cluster page): a refusal must
	// never start so, whatever the other member says.
	if low := strings.ToLower(reason); strings.HasPrefix(low, "applied") || strings.HasPrefix(low, "taken") {
		reason = "not taken: " + reason
	}
	if me.Release != "" && peer.Release != "" && me.Release != peer.Release {
		return reason + ". The members run different releases (" + me.Release + " here, " + peer.Release + " there). The other member cannot take settings that only the newer release knows, until the two members run the same release"
	}
	return reason
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// ServeEnrol answers one new member on the establishing gateway, over a
// TLS connection that has no client certificate yet.
func ServeEnrol(c *tls.Conn, own *x509.Certificate, root Root) error {
	l := newLink(c)
	if err := c.Handshake(); err != nil {
		return err
	}
	hello, err := l.read(kindHello)
	if err != nil {
		return err
	}
	exp, err := exporter(c)
	if err != nil {
		return l.refuse("%v", err)
	}
	fp := fingerprint(own)
	token, err := root.Verify(exp, fp, RoleNewMember, hello.Proof, Host(c.RemoteAddr()))
	if err != nil {
		return l.refuse("the one-time password is not correct, or this gateway does not accept a new member now")
	}
	me, err := root.Info()
	if err != nil {
		return l.refuse("this gateway cannot answer now")
	}
	if hello.Info == nil {
		return l.refuse("the hello message has no data about the gateway")
	}
	if err := joinable(hello.Channel, me, *hello.Info); err != nil {
		return l.refuse("%v", err)
	}
	proof, err := root.Proof(exp, fp, RoleEstablished)
	if err != nil {
		return l.refuse("this gateway cannot answer now")
	}
	if err := l.send(message{Kind: kindHello, Channel: Channel, Info: &me, Proof: proof}); err != nil {
		return err
	}
	req, err := l.read(kindEnrol)
	if err != nil {
		return err
	}
	cert, ca, err := root.Enrol(token, req.CSR, hello.Info.Me)
	if err != nil {
		return l.refuse("the certificate was not issued: %v", err)
	}
	return l.send(message{Kind: kindEnrolled, Cert: cert, CA: ca})
}

// Join runs the new member's side against the established gateway at addr.
// The established gateway's certificate is not issued by a CA this
// gateway trusts yet: it is checked against the fingerprint the admin
// typed (code, D294), before anything is said about the one-time
// password. Then both ends show that they know the password, for this
// very connection.
func Join(addr netip.Addr, code string, root Root) error {
	d := &net.Dialer{Timeout: ioTimeout}
	raw, err := d.Dial("tcp", netip.AddrPortFrom(addr, Port).String())
	if err != nil {
		return fmt.Errorf("the gateway at %s does not answer on the cluster port. Make sure that its cluster mode is Establish (%w)", addr, err)
	}
	defer raw.Close()
	return joinOver(raw, code, root)
}

func joinOver(raw net.Conn, code string, root Root) error {
	c := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}) // #nosec: see Join
	l := newLink(c)
	if err := c.Handshake(); err != nil {
		return fmt.Errorf("the gateway at %s does not use the cluster channel: %w", raw.RemoteAddr(), err)
	}
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return errors.New("the other gateway did not show a certificate")
	}
	// The certificate first: the proof below could be guessed at by
	// whoever received it.
	if !matchesJoinCode(certs[0], code) {
		return fmt.Errorf("the gateway at %s shows the fingerprint %s, which is not the fingerprint that you typed. It is possible that this is not the correct gateway. Nothing was sent to it", raw.RemoteAddr(), JoinCode(certs[0]))
	}
	exp, err := exporter(c)
	if err != nil {
		return err
	}
	fp := fingerprint(certs[0])
	me, err := root.Info()
	if err != nil {
		return err
	}
	proof, err := root.Proof(exp, fp, RoleNewMember)
	if err != nil {
		return err
	}
	if err := l.send(message{Kind: kindHello, Channel: Channel, Info: &me, Proof: proof}); err != nil {
		return err
	}
	hello, err := l.read(kindHello)
	if err != nil {
		return err
	}
	if _, err := root.Verify(exp, fp, RoleEstablished, hello.Proof, ""); err != nil {
		return errors.New("the other gateway does not know the one-time password. It is possible that this is not the correct gateway")
	}
	if hello.Info == nil {
		return errors.New("the other gateway did not send data about itself")
	}
	if err := joinable(hello.Channel, me, *hello.Info); err != nil {
		return err
	}
	csr, err := root.Request()
	if err != nil {
		return err
	}
	if err := l.send(message{Kind: kindEnrol, CSR: csr}); err != nil {
		return err
	}
	got, err := l.read(kindEnrolled)
	if err != nil {
		return err
	}
	return root.Install(got.Cert, got.CA, hello.Info.Me)
}

// verifyMember returns the check both ends make of the other's certificate
// once the cluster exists: issued by the cluster's CA, valid now, and
// carrying the recorded member's UUID. Names are not checked: a gateway
// certificate has none, the UUID is its identity (D36).
func verifyMember(ca *x509.Certificate, uuid string, usage x509.ExtKeyUsage) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("there is no certificate")
		}
		cert, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		pool.AddCert(ca)
		if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return fmt.Errorf("the certificate is not a certificate of this cluster: %w", err)
		}
		if got := uuidOf(cert); got != uuid {
			return fmt.Errorf("the certificate is for gateway %s, but the other member is %s", got, uuid)
		}
		return nil
	}
}

// ServerConfig is the TLS configuration of the channel's listening side
// once the cluster exists: TLS 1.3, and a client certificate of the other
// member is required.
func ServerConfig(own tls.Certificate, ca *x509.Certificate, peerUUID string) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{own},
		// The chain is checked in VerifyPeerCertificate, against the one CA.
		ClientAuth:            tls.RequireAnyClientCert,
		VerifyPeerCertificate: verifyMember(ca, peerUUID, x509.ExtKeyUsageClientAuth),
	}
}

// EnrolConfig is the TLS configuration of the establishing gateway while
// it waits for the new member: TLS 1.3, no client certificate.
func EnrolConfig(own tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{own}}
}

// Serve answers the other member on the channel once the cluster exists.
func Serve(c *tls.Conn, root Root) error {
	l := newLink(c)
	if err := c.Handshake(); err != nil {
		return err
	}
	hello, err := l.read(kindHello)
	if err != nil {
		return err
	}
	me, err := root.Info()
	if err != nil {
		return l.refuse("this gateway cannot answer now")
	}
	if hello.Info == nil {
		return l.refuse("the hello message has no data about the gateway")
	}
	if err := compatible(hello.Channel, me, *hello.Info); err != nil {
		_ = root.Seen(false, *hello.Info, err.Error(), Sync{})
		return l.refuse("%v", err)
	}
	if err := l.send(message{Kind: kindHello, Channel: Channel, Info: &me}); err != nil {
		return err
	}
	// What the other member may ask after the hello: a closed set.
	for {
		var in message
		if err := l.dec.Decode(&in); err != nil {
			return nil // it has nothing more to say
		}
		switch in.Kind {
		case kindCAKey:
			if err := root.InstallCAKey(in.Key); err != nil {
				return l.refuse("the CA key was not taken: %v", err)
			}
			if err := l.send(message{Kind: kindDone}); err != nil {
				return err
			}
		case kindConfig:
			if in.Bundle == nil {
				return l.refuse("a configuration message has no configuration")
			}
			_ = l.conn.SetDeadline(time.Now().Add(applyTimeout))
			result, err := root.ConfigIn(*in.Bundle)
			if err != nil {
				return l.refuse("the configuration was not taken: %v", err)
			}
			if err := l.send(message{Kind: kindDone, Reason: result}); err != nil {
				return err
			}
		case kindPKI:
			if in.PKI == nil {
				return l.refuse("a PKI message has no PKI")
			}
			result, err := root.PKIIn(*in.PKI)
			if err != nil {
				// Not the end of the visit: the configuration may follow.
				if err := l.send(message{Kind: kindRefused, Reason: "the PKI was not taken: " + err.Error()}); err != nil {
					return err
				}
				continue
			}
			if err := l.send(message{Kind: kindDone, Reason: result}); err != nil {
				return err
			}
		case kindAccounts:
			if in.Accounts == nil {
				return l.refuse("an accounts message has no accounts")
			}
			result, err := root.AccountsIn(*in.Accounts)
			if err != nil {
				if err := l.send(message{Kind: kindRefused, Reason: "the accounts were not taken: " + err.Error()}); err != nil {
					return err
				}
				continue
			}
			if err := l.send(message{Kind: kindDone, Reason: result}); err != nil {
				return err
			}
		case kindStatus:
			b, err := root.StatusOut()
			if err != nil {
				if err := l.send(message{Kind: kindRefused, Reason: "the gateway cannot read the status: " + err.Error()}); err != nil {
					return err
				}
				continue
			}
			if err := l.send(message{Kind: kindStatus, Status: b}); err != nil {
				return err
			}
		case kindAsset:
			if in.Asset == nil {
				return l.refuse("a request for a picture does not name the picture")
			}
			data, err := root.AssetOut(in.Asset.Hash)
			if err != nil {
				if err := l.send(message{Kind: kindRefused, Reason: "this gateway does not have that picture"}); err != nil {
					return err
				}
				continue
			}
			if err := l.send(message{Kind: kindAsset, Asset: &Asset{Hash: in.Asset.Hash, Data: data}}); err != nil {
				return err
			}
		case kindDiag:
			if len(in.Diag) == 0 {
				return l.refuse("a request for a tool does not name the tool")
			}
			_ = l.conn.SetDeadline(time.Now().Add(diagTimeout + ioTimeout))
			b, err := root.DiagOut(in.Diag)
			if err != nil {
				if err := l.send(message{Kind: kindRefused, Reason: err.Error()}); err != nil {
					return err
				}
				continue
			}
			if err := l.send(message{Kind: kindDiag, Diag: b}); err != nil {
				return err
			}
		case kindUsedCodes:
			if len(in.UsedCodes) > MaxUsedCodes {
				return l.refuse("there are too many used codes in one message")
			}
			if err := root.UsedCodesIn(in.UsedCodes); err != nil {
				if err := l.send(message{Kind: kindRefused, Reason: "the used codes were not taken: " + err.Error()}); err != nil {
					return err
				}
				continue
			}
			if err := l.send(message{Kind: kindDone}); err != nil {
				return err
			}
		case kindDone:
			return nil
		default:
			return l.refuse("%q is not a request that a member can make", in.Kind)
		}
	}
}

// Call is one visit to the other member: hello both ways, and, from the
// gateway the cluster was formed on, the CA's key if the other member does
// not hold it yet. It returns what the other member said about itself.
func Call(addrs []string, own tls.Certificate, ca *x509.Certificate, peerUUID string, giveCAKey bool, root Root) (Info, Sync, error) {
	me, err := root.Info()
	if err != nil {
		return Info{}, Sync{}, err
	}
	cfg := clientConfig(own, ca, peerUUID)
	var last error
	for _, a := range Order(addrs) {
		info, sync, err := callOver(netip.AddrPortFrom(a, Port).String(), cfg, me, giveCAKey, root)
		if err == nil {
			return info, sync, nil
		}
		// An answer that says "not compatible" is an answer: another
		// address of the same gateway would say the same.
		if info.Me.UUID != "" {
			return info, sync, err
		}
		last = err
	}
	if last == nil {
		last = errors.New("the address of the other member is not known")
	}
	return Info{}, Sync{}, last
}

// callOver is one visit over one address.
func callOver(target string, cfg *tls.Config, me Info, giveCAKey bool, root Root) (Info, Sync, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.Dial("tcp", target)
	if err != nil {
		return Info{}, Sync{}, err
	}
	defer raw.Close()
	c := tls.Client(raw, cfg)
	l := newLink(c)
	if err := c.Handshake(); err != nil {
		return Info{}, Sync{}, err
	}
	if err := l.send(message{Kind: kindHello, Channel: Channel, Info: &me}); err != nil {
		return Info{}, Sync{}, err
	}
	hello, err := l.read(kindHello)
	if err != nil {
		return Info{}, Sync{}, err
	}
	if hello.Info == nil {
		return Info{}, Sync{}, errors.New("the other member did not send data about itself")
	}
	peer := *hello.Info
	sync := Sync{Revision: peer.Config.Revision, PKIRevision: peer.PKI.Revision}
	if err := compatible(hello.Channel, me, peer); err != nil {
		return peer, sync, err
	}
	if giveCAKey && !peer.HasCAKey {
		// Root gives the key only in the hour after the join (D293); after
		// that the members go on without it: synchronising does not need it.
		if key, err := root.CAKey(); err == nil {
			if err := l.send(message{Kind: kindCAKey, Key: key}); err != nil {
				return peer, sync, err
			}
			if _, err := l.read(kindDone); err != nil {
				return peer, sync, err
			}
			peer.HasCAKey = true
		}
	}
	// The PKI first: a configuration may name a certificate that comes
	// with it.
	sync.PKIAction = SyncAction(me.PKI, peer.PKI)
	switch sync.PKIAction {
	case ActNone:
		if me.PKI.Synced != me.PKI.Hash || me.PKI.Adopt || me.PKI.Force {
			if err := root.PKISynced(me.PKI.Hash); err != nil {
				return peer, sync, err
			}
		}
	case ActPush:
		atLeast := 0
		if peer.PKI.Revision >= me.PKI.Revision {
			atLeast = peer.PKI.Revision + 1
		}
		b, err := root.PKIOut(atLeast)
		if err != nil {
			sync.PKIResult = "the data was not sent: " + err.Error()
			break
		}
		if err := l.send(message{Kind: kindPKI, PKI: &b}); err != nil {
			return peer, sync, err
		}
		done, err := l.read(kindDone)
		if err != nil {
			if done.Kind != kindRefused {
				return peer, sync, err
			}
			// The other member answered and would not take it; the visit
			// goes on.
			sync.PKIResult = notTaken(me, peer, err.Error())
			break
		}
		sync.PKIResult, sync.PKIRevision = done.Reason, b.Revision
		if err := root.PKISynced(PKIHash(b.Files)); err != nil {
			return peer, sync, err
		}
	}
	// The admin accounts, when both members know theirs.
	if action, mine, theirs, merge := AccountsAction(me, peer); mine != nil {
		withKeys := mine == me.AccountsKeys
		sync.AccountsRevision, sync.AccountsAction = theirs.Revision, action
		switch action {
		case ActNone:
			if mine.Synced != mine.Hash || mine.Adopt || mine.Force {
				if err := root.AccountsSynced(mine.Hash, withKeys); err != nil {
					return peer, sync, err
				}
			}
		case ActPush:
			atLeast := 0
			if theirs.Revision >= mine.Revision {
				atLeast = theirs.Revision + 1
			}
			b, err := root.AccountsOut(atLeast, withKeys)
			if err != nil {
				sync.AccountsResult = "the data was not sent: " + err.Error()
				break
			}
			b.Merge = merge
			if err := l.send(message{Kind: kindAccounts, Accounts: &b}); err != nil {
				return peer, sync, err
			}
			done, err := l.read(kindDone)
			if err != nil {
				if done.Kind != kindRefused {
					return peer, sync, err
				}
				sync.AccountsResult = notTaken(me, peer, err.Error())
				break
			}
			sync.AccountsResult, sync.AccountsRevision = done.Reason, b.Revision
			if err := root.AccountsSynced(b.Hash(), withKeys); err != nil {
				return peer, sync, err
			}
		}
	}
	// The configuration: the same on both, or one of them sends.
	sync.Action = SyncAction(me.Config, peer.Config)
	switch sync.Action {
	case ActNone:
		if me.Config.Synced != me.Config.Hash || me.Config.Adopt || me.Config.Force {
			if err := root.ConfigSynced(me.Config.Hash); err != nil {
				return peer, sync, err
			}
		}
	case ActPush:
		atLeast := 0
		if peer.Config.Revision >= me.Config.Revision {
			atLeast = peer.Config.Revision + 1
		}
		b, err := root.ConfigOut(atLeast)
		if err != nil {
			// This member is not ready to send (a commit of its own waits
			// to be confirmed): the other member is there all the same.
			sync.Result = "the data was not sent: " + err.Error()
			_ = l.send(message{Kind: kindDone})
			return peer, sync, nil
		}
		_ = l.conn.SetDeadline(time.Now().Add(applyTimeout))
		if err := l.send(message{Kind: kindConfig, Bundle: &b}); err != nil {
			return peer, sync, err
		}
		done, err := l.read(kindDone)
		if err != nil {
			// The other member answered and would not take it: that is
			// the result of this visit, not a member that is gone.
			sync.Result = notTaken(me, peer, err.Error())
			_ = l.send(message{Kind: kindDone})
			return peer, sync, nil
		}
		sync.Result, sync.Revision = done.Reason, b.Revision
		if err := root.ConfigSynced(HashOf(b.Text)); err != nil {
			return peer, sync, err
		}
	}
	_ = l.send(message{Kind: kindDone})
	return peer, sync, nil
}

// HashOf is the hash by which two members compare their configurations.
func HashOf(text []byte) string {
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:])
}

// FetchAssets asks the other member for the pictures of the login page
// that this member's configuration names and it does not have (D241). It
// is a visit of its own, after the one that brings the configuration: a
// member of an earlier release, which knows no such question, refuses it
// and nothing else is held up. It returns how many came.
func FetchAssets(addrs []string, own tls.Certificate, ca *x509.Certificate, peerUUID string, root Root) (int, error) {
	wanted, err := root.AssetsWanted()
	if err != nil || len(wanted) == 0 {
		return 0, err
	}
	me, err := root.Info()
	if err != nil {
		return 0, err
	}
	cfg := clientConfig(own, ca, peerUUID)
	var last error
	for _, a := range Order(addrs) {
		n, answered, err := assetsOver(netip.AddrPortFrom(a, Port).String(), cfg, me, wanted, root)
		if err == nil || answered {
			return n, err
		}
		last = err
	}
	if last == nil {
		last = errors.New("the address of the other member is not known")
	}
	return 0, last
}

func assetsOver(target string, cfg *tls.Config, me Info, wanted []string, root Root) (n int, answered bool, err error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.Dial("tcp", target)
	if err != nil {
		return 0, false, err
	}
	defer raw.Close()
	c := tls.Client(raw, cfg)
	l := newLink(c)
	if err := c.Handshake(); err != nil {
		return 0, false, err
	}
	if err := l.send(message{Kind: kindHello, Channel: Channel, Info: &me}); err != nil {
		return 0, false, err
	}
	hello, err := l.read(kindHello)
	if err != nil {
		return 0, hello.Kind == kindRefused, err
	}
	if hello.Info == nil {
		return 0, true, errors.New("the other member did not send data about itself")
	}
	if err := compatible(hello.Channel, me, *hello.Info); err != nil {
		return 0, true, err
	}
	// A few at most: the login page has two pictures.
	if len(wanted) > 4 {
		wanted = wanted[:4]
	}
	for _, hash := range wanted {
		_ = l.conn.SetDeadline(time.Now().Add(ioTimeout))
		if err := l.send(message{Kind: kindAsset, Asset: &Asset{Hash: hash}}); err != nil {
			return n, true, err
		}
		m, err := l.read(kindAsset)
		if err != nil {
			// It does not have this one (yet), or does not know the question.
			if m.Kind == kindRefused {
				continue
			}
			return n, true, err
		}
		if m.Asset == nil || m.Asset.Hash != hash {
			continue
		}
		if err := root.AssetIn(*m.Asset); err == nil {
			n++
		}
	}
	_ = l.send(message{Kind: kindDone})
	return n, true, nil
}

// AskStatus is a short visit that asks the other member for its status and
// nothing else: hello both ways, the question, the answer.
func AskStatus(addrs []string, own tls.Certificate, ca *x509.Certificate, peerUUID string, root Root) ([]byte, error) {
	me, err := root.Info()
	if err != nil {
		return nil, err
	}
	cfg := clientConfig(own, ca, peerUUID)
	var last error
	for _, a := range Order(addrs) {
		b, answered, err := statusOver(netip.AddrPortFrom(a, Port).String(), cfg, me)
		if err == nil || answered {
			return b, err
		}
		last = err
	}
	if last == nil {
		last = errors.New("the address of the other member is not known")
	}
	return nil, last
}

func statusOver(target string, cfg *tls.Config, me Info) (status []byte, answered bool, err error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.Dial("tcp", target)
	if err != nil {
		return nil, false, err
	}
	defer raw.Close()
	c := tls.Client(raw, cfg)
	l := newLink(c)
	if err := c.Handshake(); err != nil {
		return nil, false, err
	}
	if err := l.send(message{Kind: kindHello, Channel: Channel, Info: &me}); err != nil {
		return nil, false, err
	}
	hello, err := l.read(kindHello)
	if err != nil {
		return nil, hello.Kind == kindRefused, err
	}
	if hello.Info == nil {
		return nil, true, errors.New("the other member did not send data about itself")
	}
	if err := compatible(hello.Channel, me, *hello.Info); err != nil {
		return nil, true, err
	}
	if err := l.send(message{Kind: kindStatus}); err != nil {
		return nil, true, err
	}
	m, err := l.read(kindStatus)
	_ = l.send(message{Kind: kindDone})
	if err != nil {
		return nil, true, err
	}
	return m.Status, true, nil
}

// AskDiag is a short visit that has the other member run a
// troubleshooting tool (D264): hello both ways, the request, the answer.
func AskDiag(addrs []string, own tls.Certificate, ca *x509.Certificate, peerUUID string, root Root, request []byte) ([]byte, error) {
	me, err := root.Info()
	if err != nil {
		return nil, err
	}
	cfg := clientConfig(own, ca, peerUUID)
	var last error
	for _, a := range Order(addrs) {
		b, answered, err := diagOver(netip.AddrPortFrom(a, Port).String(), cfg, me, request)
		if err == nil || answered {
			return b, err
		}
		last = err
	}
	if last == nil {
		last = errors.New("the address of the other member is not known")
	}
	return nil, last
}

func diagOver(target string, cfg *tls.Config, me Info, request []byte) (answer []byte, answered bool, err error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.Dial("tcp", target)
	if err != nil {
		return nil, false, err
	}
	defer raw.Close()
	c := tls.Client(raw, cfg)
	l := newLink(c)
	if err := c.Handshake(); err != nil {
		return nil, false, err
	}
	if err := l.send(message{Kind: kindHello, Channel: Channel, Info: &me}); err != nil {
		return nil, false, err
	}
	hello, err := l.read(kindHello)
	if err != nil {
		return nil, hello.Kind == kindRefused, err
	}
	if hello.Info == nil {
		return nil, true, errors.New("the other member did not send data about itself")
	}
	if err := compatible(hello.Channel, me, *hello.Info); err != nil {
		return nil, true, err
	}
	if err := l.send(message{Kind: kindDiag, Diag: request}); err != nil {
		return nil, true, err
	}
	_ = l.conn.SetDeadline(time.Now().Add(diagTimeout + 2*ioTimeout))
	m, err := l.read(kindDiag)
	_ = l.send(message{Kind: kindDone})
	if err != nil {
		return nil, true, err
	}
	return m.Diag, true, nil
}

// PKIHash is the hash by which two members compare their PKI.
func PKIHash(files map[string][]byte) string { return pkisync.Hash(files) }

// clientConfig is the TLS configuration of a visit to the other member.
func clientConfig(own tls.Certificate, ca *x509.Certificate, peerUUID string) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{own},
		// Checked in VerifyPeerCertificate: by the cluster's CA and the
		// member's UUID, not by a name.
		InsecureSkipVerify:    true, // #nosec
		VerifyPeerCertificate: verifyMember(ca, peerUUID, x509.ExtKeyUsageServerAuth),
	}
}

// Order puts a member's addresses in the order they are tried: IPv6
// first, then IPv4 (D30). Link-local addresses are left out: they need an
// interface to go with them.
func Order(addrs []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range addrs {
		if a, err := netip.ParseAddr(s); err == nil && !a.IsLinkLocalUnicast() && !a.IsLoopback() && !a.IsUnspecified() {
			out = append(out, a.Unmap())
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Is6() && !out[j].Is6() })
	return out
}

// InSubnets reports whether an address is inside one of the subnets and
// is none of the gateway's own addresses there: where the other gateway of
// a join must be (SPEC §8.4 step 4).
func InSubnets(a netip.Addr, own []netip.Prefix) bool {
	a = a.Unmap()
	for _, p := range own {
		if p.Addr().Unmap() == a {
			return false
		}
	}
	for _, p := range own {
		if p.Masked().Contains(a) {
			return true
		}
	}
	return false
}
