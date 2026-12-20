// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package cluster

// What the cluster channel's process asks of vgwd, over the socket that is
// for this alone: the names of the questions and what each carries. vgwd
// answers these and nothing else on that socket.
const (
	AskInfo           = "info"
	AskProof          = "proof"
	AskVerify         = "verify"
	AskRequest        = "request"
	AskEnrol          = "enrol"
	AskInstall        = "install"
	AskCAKey          = "ca-key"
	AskInstallCAKey   = "install-ca-key"
	AskSeen           = "seen"
	AskConfigOut      = "config-out"
	AskConfigIn       = "config-in"
	AskConfigSynced   = "config-synced"
	AskPKIOut         = "pki-out"
	AskPKIIn          = "pki-in"
	AskPKISynced      = "pki-synced"
	AskAccountsOut    = "accounts-out"
	AskAccountsIn     = "accounts-in"
	AskAccountsSynced = "accounts-synced"
	// The pictures of the login page (D241): which this member lacks,
	// one to give the other, one that came from it.
	AskAssetsWanted = "assets-wanted"
	AskAssetOut     = "asset-out"
	AskAssetIn      = "asset-in"
	// The other member's status: AskStatusOut makes this member's for the
	// other; AskStatusWanted asks whether an admin here wants the other
	// member's now; AskPeerStatus hands it over (a PeerStatus).
	AskStatusOut    = "status-out"
	AskStatusWanted = "status-wanted"
	AskPeerStatus   = "peer-status"
	// AskDue asks whether a visit to the other member is wanted now, not
	// at the next round: a commit waits to be sent.
	AskDue = "due"
	// Troubleshooting on the other member (D264). On the member the admin
	// is on: AskDiagWanted hands the channel's process a tool to run on the
	// other member (a DiagJob; ID 0 when there is none), AskDiagAnswer
	// brings what came back (a DiagAnswer). On the member that runs it:
	// AskDiagStart starts the tool (the request; the answer is its number)
	// and AskDiagPoll asks whether it has ended (a DiagPoll).
	AskDiagWanted = "diag-wanted"
	AskDiagAnswer = "diag-answer"
	AskDiagStart  = "diag-start"
	AskDiagPoll   = "diag-poll"
	// The codes of second factors that were used (D363): AskUsedCodesWanted
	// are those used here that the other member is to be told now, AskUsedCodesSent
	// says whether it was (a UsedCodesSent), AskUsedCodesIn are those used there.
	AskUsedCodesWanted = "used-codes-wanted"
	AskUsedCodesSent   = "used-codes-sent"
	AskUsedCodesIn     = "used-codes-in"
	// AskJoined ends a join on the new member: empty for success, else
	// the reason in words.
	AskJoined = "joined"
)

// ProofQuestion is the session a proof is for; Proof is set when one is
// to be checked.
type ProofQuestion struct {
	Exporter   []byte `json:"exporter"`
	ServerCert string `json:"server_cert"`
	Role       string `json:"role"`
	Proof      []byte `json:"proof,omitempty"`
	From       string `json:"from,omitempty"` // the address it came from
}

// AccountsOutQuestion asks for the accounts to send, with their SSH keys
// or without (D362); AccountsSyncedQuestion says that both members hold
// what has this hash.
type AccountsOutQuestion struct {
	AtLeast  int  `json:"at_least"`
	WithKeys bool `json:"with_keys,omitempty"`
}

type AccountsSyncedQuestion struct {
	Hash     string `json:"hash"`
	WithKeys bool   `json:"with_keys,omitempty"`
}

// Certificates is a gateway certificate and the certificate of its CA.
type Certificates struct {
	Cert []byte `json:"cert"`
	CA   []byte `json:"ca"`
}

// EnrolQuestion asks for the new member's certificate.
type EnrolQuestion struct {
	Token string `json:"token"`
	CSR   []byte `json:"csr"`
	Peer  Member `json:"peer"`
}

// InstallQuestion gives the new member its certificate and the gateway it
// came from.
type InstallQuestion struct {
	Certificates
	Peer Member `json:"peer"`
}

// SeenReport says whether the other member answered.
type SeenReport struct {
	OK     bool   `json:"ok"`
	Peer   Info   `json:"peer"`
	Detail string `json:"detail"`
	Sync   Sync   `json:"sync"`
}

// PeerStatus is the other member's status as the channel's process got it,
// or why it did not.
type PeerStatus struct {
	OK     bool   `json:"ok"`
	Data   []byte `json:"data,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Status is what an admin is told about the cluster.
type Status struct {
	State
	// Me is this gateway.
	Me Member `json:"me"`
	// Fingerprint is this gateway's certificate as a new member is to be
	// told it (JoinCode, D294).
	Fingerprint string `json:"fingerprint,omitempty"`
	// Since the other member last answered: PeerOK, when, what release it
	// runs, and, when it did not answer or does not fit, why.
	PeerOK      bool   `json:"peer_ok"`
	PeerSeen    int64  `json:"peer_seen,omitempty"`
	PeerRelease string `json:"peer_release,omitempty"`
	PeerDetail  string `json:"peer_detail,omitempty"`
	// The configuration: this member's revision, the other's, and what the
	// last visit did about it (in step, sent, waiting for the other,
	// conflict), with what the other member said when one was sent.
	Revision     int    `json:"revision"`
	PeerRevision int    `json:"peer_revision,omitempty"`
	SyncAction   string `json:"sync_action,omitempty"`
	SyncResult   string `json:"sync_result,omitempty"`
	// The PKI, in the same terms.
	PKIRevision     int    `json:"pki_revision"`
	PeerPKIRevision int    `json:"peer_pki_revision,omitempty"`
	PKIAction       string `json:"pki_action,omitempty"`
	PKIResult       string `json:"pki_result,omitempty"`
	// The admin accounts, in the same terms; AccountsKnown is false while
	// the process that holds them has not said what they are.
	AccountsKnown        bool   `json:"accounts_known"`
	AccountsRevision     int    `json:"accounts_revision"`
	PeerAccountsRevision int    `json:"peer_accounts_revision,omitempty"`
	AccountsAction       string `json:"accounts_action,omitempty"`
	AccountsResult       string `json:"accounts_result,omitempty"`
}

// UsedCodesSent says whether the other member took what it was told.
type UsedCodesSent struct {
	OK   bool       `json:"ok"`
	Used []UsedCode `json:"used"`
}

// DiagJob is a troubleshooting tool to run on the other member: the
// request as vgwd made it, which the channel does not read.
type DiagJob struct {
	ID      int    `json:"id"`
	Request []byte `json:"request,omitempty"`
}

// DiagAnswer is what the other member answered to a DiagJob, or why it
// did not.
type DiagAnswer struct {
	ID     int    `json:"id"`
	OK     bool   `json:"ok"`
	Data   []byte `json:"data,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// DiagPoll says whether a tool started for the other member has ended,
// and with what.
type DiagPoll struct {
	Done bool   `json:"done"`
	Data []byte `json:"data,omitempty"`
}
