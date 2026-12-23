// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package accounts is the store of local admin accounts (SPEC §9, D70,
// D71): one SQLite file owned by vgw-api, which is the only thing that
// checks a login.
//
// No password is stored: only the PBKDF2-HMAC-SHA-512 result with a random
// salt per account (D20), from which the password cannot be recovered.
// A second factor is required (TOTP here; passkeys are added later).
package accounts

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"roswell-vpn-gateway/internal/ratelimit"
	"roswell-vpn-gateway/internal/totp"
)

// Roles (SPEC §9).
const (
	RoleSuperuser = "superuser" // everything, including accounts
	RoleAdmin     = "admin"     // configure and commit
	RoleOperator  = "operator"  // tunnel actions, no configuration
	RoleReadOnly  = "read-only"
	RoleAuditor   = "auditor" // logs only
)

// Roles lists them, most privileged first.
var Roles = []string{RoleSuperuser, RoleAdmin, RoleOperator, RoleReadOnly, RoleAuditor}

// Password rules, and how many failed logins to an account from one source
// address have further ones from there refused, and how long.
const (
	MinPassword   = 12
	Iterations    = 210000 // PBKDF2-HMAC-SHA-512
	saltBytes     = 32
	keyBytes      = 64
	MaxFailures   = 5
	LockoutPeriod = 15 * time.Minute
)

// Errors a caller may show. ErrLogin covers a wrong name, a wrong password
// and a wrong code alike: the answer never says which.
var (
	ErrLogin    = errors.New("login failed")
	ErrExists   = errors.New("an account with that name exists already")
	ErrNotFound = errors.New("an account with that name does not exist")
	ErrLast     = errors.New("this is the last superuser account. It cannot be removed")
)

var reName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)

// reExternal is a name as a directory may have it (D280): as the gateway's
// own, or with a digit first, and with a domain after an @ (a user
// principal name). The @ keeps such a name apart from every local one.
var reExternal = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}(@[a-z0-9][a-z0-9.-]{0,127})?$`)

// ExternalName reports whether a directory's admin can have this name here.
func ExternalName(name string) bool { return reExternal.MatchString(name) }

// Account is what callers may know about an account. It holds no secret.
type Account struct {
	Name    string
	Role    string
	MFA     bool // a second factor is enrolled and confirmed
	Created time.Time
	// Failures over all addresses the account has not logged in from, and
	// until when logins from such addresses wait; zero when they do not.
	Failures int
	Held     time.Time
	// NoPassword: nobody has chosen a password yet. Releases before 1.12
	// gave the first account one that is the same on every gateway (D253);
	// it opens nothing any more, until one is set (D362).
	NoPassword bool
	// Source is "" for an account of the gateway's own, or what knows the
	// admin: SourceLDAP (D279). Such an account has no password here; it
	// holds the role the directory gave at the last login, and the
	// gateway's second factor.
	Source string
}

// SourceLDAP: the admin is known to a directory. SourceRADIUS: to a
// RADIUS server (D281). SourceTACACS: to a TACACS+ server (D299).
const (
	SourceLDAP   = "ldap"
	SourceRADIUS = "radius"
	SourceTACACS = "tacacs"
	// sourceRetired is single sign-on (SAML, D282), removed (D299): its
	// admins' accounts are deleted, and none is taken from the other
	// member.
	sourceRetired = "saml"
)

// KnownSource reports whether a source of an account is one there is.
func KnownSource(s string) bool {
	return s == "" || s == SourceLDAP || s == SourceRADIUS || s == SourceTACACS
}

// InitialName is the name of the account that setup makes, with the
// password the admin chose there (D305, D362).
const InitialName = "admin"

// Store is the account database.
type Store struct {
	db *sql.DB
	// Now is the clock; tests replace it.
	Now func() time.Time
	// Iterations of PBKDF2 for new passwords. Tests lower it; an existing
	// password is always checked with the count it was stored with.
	Iterations int

	// What single source addresses did (attempts.go).
	tryMu sync.Mutex
	pairs *ratelimit.BySource
}

const schema = `
CREATE TABLE IF NOT EXISTS accounts (
	name          TEXT PRIMARY KEY,
	role          TEXT NOT NULL,
	salt          BLOB NOT NULL,
	hash          BLOB NOT NULL,
	iterations    INTEGER NOT NULL,
	totp_secret   BLOB,
	totp_ok       INTEGER NOT NULL DEFAULT 0,
	totp_step     INTEGER NOT NULL DEFAULT 0,
	failures      INTEGER NOT NULL DEFAULT 0,
	locked_until  INTEGER NOT NULL DEFAULT 0,
	created       INTEGER NOT NULL
);`

// Open opens the store at path, creating it if needed.
func Open(path string) (*Store, error) {
	// The operating system's SQLite (libsqlite3, D290), through Debian's
	// package of the Go binding.
	db, err := sql.Open("sqlite3", "file:"+path+"?_busy_timeout=5000&_journal_mode=WAL&_foreign_keys=1")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	// The colour theme of the web interface (D219), added to a table that
	// may be older; it is each gateway's own, like the count of failures.
	if _, err := db.Exec(`ALTER TABLE accounts ADD COLUMN theme TEXT NOT NULL DEFAULT ''`); err != nil && !strings.Contains(err.Error(), "duplicate column") {
		db.Close()
		return nil, err
	}
	// Whether nobody has chosen the password yet (NoPassword). The column
	// has the name of what it was for (D253): the members of a cluster
	// exchange it, and one may run an earlier release.
	if _, err := db.Exec(`ALTER TABLE accounts ADD COLUMN must_change INTEGER NOT NULL DEFAULT 0`); err != nil && !strings.Contains(err.Error(), "duplicate column") {
		db.Close()
		return nil, err
	}
	// Who knows the admin (D279): "" is this store.
	if _, err := db.Exec(`ALTER TABLE accounts ADD COLUMN source TEXT NOT NULL DEFAULT ''`); err != nil && !strings.Contains(err.Error(), "duplicate column") {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`DELETE FROM accounts WHERE source=?`, sourceRetired); err != nil {
		db.Close()
		return nil, err
	}
	// A password that was given out with the product is not kept either
	// (D362). Not random bytes: both members of a cluster do this by
	// themselves, and must come to the same.
	if _, err := db.Exec(`UPDATE accounts SET salt=?, hash=? WHERE must_change=1 AND source=''`, make([]byte, saltBytes), make([]byte, keyBytes)); err != nil {
		db.Close()
		return nil, err
	}
	// Failed logins over all addresses (D361): when the last one was, and
	// how many waits they made, beside the count and the end of the wait,
	// which were a lock for everybody before; and where each account logged
	// in from.
	for _, q := range []string{`ALTER TABLE accounts ADD COLUMN failed_at INTEGER NOT NULL DEFAULT 0`, `ALTER TABLE accounts ADD COLUMN holds INTEGER NOT NULL DEFAULT 0`,
		`CREATE TABLE IF NOT EXISTS sources (name TEXT NOT NULL, source TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY (name, source))`} {
		if _, err := db.Exec(q); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			db.Close()
			return nil, err
		}
	}
	// The SSH keys (D362). An earlier release that had the store meanwhile
	// may have deleted or demoted accounts that have some.
	for _, q := range []string{keySchema, namesSchema} {
		if _, err := db.Exec(q); err != nil {
			db.Close()
			return nil, err
		}
	}
	if err := purgeKeys(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, Now: time.Now, Iterations: Iterations, pairs: ratelimit.NewBySource(MaxFailures, LockoutPeriod)}, nil
}

// First gives a gateway being set up its first account (D305, D362): the
// superuser admin, with the password the admin chose. A store that has the
// account already, because a setup was undone and is run again, gets the
// new password.
func (s *Store) First(password string) error {
	err := s.Create(InitialName, RoleSuperuser, password)
	if errors.Is(err, ErrExists) {
		err = s.SetPassword(InitialName, password)
	}
	return err
}

// Close closes the store.
func (s *Store) Close() error { return s.db.Close() }

func validRole(r string) bool {
	for _, x := range Roles {
		if x == r {
			return true
		}
	}
	return false
}

func (s *Store) derive(password string, salt []byte, iter int) ([]byte, error) {
	return pbkdf2.Key(sha512.New, password, salt, iter, keyBytes)
}

// CheckPassword says what is wrong with a new password, or nil.
func CheckPassword(p string) error {
	if len(p) < MinPassword {
		return fmt.Errorf("the password must have at least %d characters", MinPassword)
	}
	if len(p) > 1024 {
		return errors.New("the password is too long")
	}
	return nil
}

// Create adds an account. It has no second factor yet: the first login
// enrols one.
func (s *Store) Create(name, role, password string) error {
	if !reName.MatchString(name) {
		return errors.New("the name must start with a lower-case letter. It can contain only lower-case letters, digits, dots, dashes and underscores. The maximum length is 32 characters")
	}
	if !validRole(role) {
		return fmt.Errorf("unknown role %q", role)
	}
	if err := CheckPassword(password); err != nil {
		return err
	}
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	hash, err := s.derive(password, salt, s.Iterations)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`INSERT OR IGNORE INTO accounts (name, role, salt, hash, iterations, created) VALUES (?,?,?,?,?,?)`,
		name, role, salt, hash, s.Iterations, s.Now().Unix())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrExists
	}
	return nil
}

// ErrExternal: the account's password and role are a directory's.
var ErrExternal = errors.New("a server outside the gateway knows this admin. The password and the role are set on that server")

// External records an admin a directory has just accepted, with the role
// it gave (D279): a new account without a password, or the role of the
// one there is. An account of the gateway's own with that name stays what
// it is, and is an error here: such a name is never asked of a directory.
func (s *Store) External(name, role, source string) (Account, error) {
	if !reExternal.MatchString(name) {
		return Account{}, errors.New("the name contains characters that an admin name cannot contain, or the name is too long")
	}
	if !validRole(role) || source == "" {
		return Account{}, fmt.Errorf("unknown role %q", role)
	}
	r, err := s.get(name)
	switch {
	case errors.Is(err, ErrNotFound):
		// No password can ever match: the stored form is of random bytes
		// nothing was derived from, and CheckPasswordOf refuses the
		// account before it looks.
		salt, hash, err := noPassword()
		if err != nil {
			return Account{}, err
		}
		if _, err := s.db.Exec(`INSERT INTO accounts (name, role, salt, hash, iterations, created, source) VALUES (?,?,?,?,?,?,?)`,
			name, role, salt, hash, s.Iterations, s.Now().Unix(), source); err != nil {
			return Account{}, err
		}
	case err != nil:
		return Account{}, err
	case r.Source == "":
		return Account{}, ErrExists
	default:
		// The failure count stays: it is cleared when the whole login
		// succeeds (LoginDone, or CheckCode for the second factor), so a
		// directory's password does not give unlimited guesses at the
		// gateway's code.
		if _, err := s.db.Exec(`UPDATE accounts SET role=?, source=? WHERE name=?`, role, source, name); err != nil {
			return Account{}, err
		}
		if err := purgeKeys(s.db); err != nil {
			return Account{}, err
		}
	}
	return s.Get(name)
}

// LoginDone is a login that has just succeeded, from a source address,
// without a code of the gateway's: an admin of a directory or a server who
// is asked no second factor here.
func (s *Store) LoginDone(name, source string) { s.loggedIn(name, source) }

// ExternalFailed counts a login the directory refused against the account
// there is for that admin, as a wrong password is counted.
func (s *Store) ExternalFailed(name, source string) {
	if r, err := s.get(name); err == nil && r.Source != "" {
		_, _ = s.try(name, source)
	}
}

// ExternalTry counts a login of an admin outside the gateway as a failure
// before the password is asked about out there (D363): that takes a moment,
// and logins sent at the same time would all find the account open. undo is
// for one that was right, or that nobody could answer. An error is
// Refused's: the login is not to be checked.
func (s *Store) ExternalTry(name, source string) (undo func(), err error) {
	return s.try(name, source)
}

// SetPassword replaces an account's password, and ends every refusal of
// logins to it.
func (s *Store) SetPassword(name, password string) error {
	if a, err := s.Get(name); err == nil && a.Source != "" {
		return ErrExternal
	}
	if err := CheckPassword(password); err != nil {
		return err
	}
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	hash, err := s.derive(password, salt, s.Iterations)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE accounts SET salt=?, hash=?, iterations=?, must_change=0 WHERE name=?`,
		salt, hash, s.Iterations, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	s.clear(name)
	return nil
}

type row struct {
	Account
	salt, hash, secret []byte
	iter               int
	step               int64
	hold               ratelimit.Hold
}

func (s *Store) get(name string) (*row, error) {
	var r row
	var created, held, failed int64
	var ok, must int
	err := s.db.QueryRow(`SELECT name, role, salt, hash, iterations, totp_secret, totp_ok, totp_step, failures, locked_until, failed_at, holds, created, must_change, source
		FROM accounts WHERE name=?`, name).Scan(&r.Name, &r.Role, &r.salt, &r.hash, &r.iter, &r.secret, &ok, &r.step, &r.hold.Failures, &held, &failed, &r.hold.Level, &created, &must, &r.Source)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.MFA, r.Created, r.NoPassword = ok == 1, time.Unix(created, 0), must == 1
	if failed > 0 {
		r.hold.Last = time.Unix(failed, 0)
	}
	if held > 0 {
		r.hold.Until = time.Unix(held, 0)
	}
	now := s.Now()
	if r.Failures = r.hold.At(now).Failures; r.hold.Held(now) {
		r.Held = r.hold.Until
	}
	return &r, nil
}

// HasSuperuser reports whether there is a superuser of the gateway's own. A
// gateway that was set up always has one: the last cannot be deleted.
func (s *Store) HasSuperuser() (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM accounts WHERE role=? AND source=''`, RoleSuperuser).Scan(&n)
	return n > 0, err
}

// Get returns an account.
func (s *Store) Get(name string) (Account, error) {
	r, err := s.get(name)
	if err != nil {
		return Account{}, err
	}
	return r.Account, nil
}

// List returns every account, by name.
func (s *Store) List() ([]Account, error) {
	rows, err := s.db.Query(`SELECT name FROM accounts ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		names = append(names, n)
	}
	rows.Close()
	var out []Account
	for _, n := range names {
		a, err := s.Get(n)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// Spend takes the time of checking a password, for a login that is refused
// without one (D361).
func (s *Store) Spend(password string) {
	_, _ = s.derive(password, make([]byte, saltBytes), s.Iterations)
}

// CheckPasswordOf checks the first factor of a login from a source address
// (ratelimit.Source; "" for the gateway itself). A wrong name costs the same
// time as a wrong password, and so does a login that is refused unchecked.
func (s *Store) CheckPasswordOf(name, password, source string) (Account, error) {
	r, err := s.get(name)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Account{}, err
	}
	if r == nil {
		s.Spend(password)
		return Account{}, ErrLogin
	}
	undo, err := s.try(r.Name, source)
	if err != nil {
		s.Spend(password)
		return Account{}, err
	}
	got, derr := s.derive(password, r.salt, r.iter)
	// An admin of a directory has no password here (D279), nor has an
	// account whose password was given out with the product (D362).
	if derr != nil || r.Source != "" || r.NoPassword || subtle.ConstantTimeCompare(got, r.hash) != 1 {
		return Account{}, ErrLogin
	}
	undo()
	return r.Account, nil
}

// CheckCode checks the second factor of an account whose password was just
// checked, and completes the login.
func (s *Store) CheckCode(name, code, source string) error {
	r, err := s.get(name)
	if err != nil {
		return ErrLogin
	}
	if !r.MFA || len(r.secret) == 0 {
		return errors.New("the account has no second factor")
	}
	undo, err := s.try(name, source)
	if err != nil {
		return err
	}
	now := s.Now()
	last, ahead := r.step, totp.Step(now)+totp.Skew
	if last > ahead {
		last = 0 // used while the clock was ahead: no code of now (D364)
	}
	step, ok := totp.Verify(r.secret, code, now, last)
	if !ok {
		return ErrLogin
	}
	// The step is stored only if it is later than the one stored: of two
	// logins with the same code at the same moment, one succeeds.
	res, err := s.db.Exec(`UPDATE accounts SET totp_step=? WHERE name=? AND (totp_step<? OR totp_step>?)`, step, name, step, ahead)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLogin
	}
	undo()
	s.loggedIn(name, source)
	return nil
}

// UsedSince lists the accounts whose codes were used up to a time step that
// is not before since (D363).
func (s *Store) UsedSince(since int64) (map[string]int64, error) {
	rows, err := s.db.Query(`SELECT name, totp_step FROM accounts WHERE totp_ok=1 AND totp_step>=?`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var name string
		var step int64
		if err := rows.Scan(&name, &step); err != nil {
			return nil, err
		}
		out[name] = step
	}
	return out, rows.Err()
}

// Used says that the codes of an account up to a time step were used on the
// other member of the cluster (D363). It only ever goes forward, and not
// past the codes that are good now: one further ahead nobody has used yet
// as this gateway's clock has it, and is told again before a code is checked.
func (s *Store) Used(name string, step int64) error {
	ahead := totp.Step(s.Now()) + totp.Skew
	if step > ahead {
		return nil
	}
	_, err := s.db.Exec(`UPDATE accounts SET totp_step=? WHERE name=? AND totp_ok=1 AND (totp_step<? OR totp_step>?)`, step, name, step, ahead)
	return err
}

// StartEnrolment gives the account a new second-factor secret, not yet in
// force, and returns it for the admin's authenticator app. One that is in
// force is left alone.
func (s *Store) StartEnrolment(name string) ([]byte, error) {
	secret, err := totp.NewSecret()
	if err != nil {
		return nil, err
	}
	res, err := s.db.Exec(`UPDATE accounts SET totp_secret=?, totp_step=0 WHERE name=? AND totp_ok=0`, secret, name)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return secret, nil
}

// Errors of ConfirmEnrolment.
var (
	ErrEnrolCode = errors.New("the code is not correct. Make sure that the two devices show the same time, then try again")
	// ErrEnrolOver: the secret was replaced or put in force by another login
	// since it was shown to this one.
	ErrEnrolOver = errors.New("another login set up the second factor during this login. Log in again")
)

// ConfirmEnrolment puts the second factor in force once the admin has
// shown, with a code, that the authenticator app has the secret: the one
// this login was given (D363). A login that was given another one before,
// and kept, cannot guess the code of the one in force. A wrong code counts
// as one does in CheckCode.
func (s *Store) ConfirmEnrolment(name, code, source string, secret []byte) error {
	r, err := s.get(name)
	if err != nil {
		return err
	}
	if r.MFA || len(secret) == 0 || subtle.ConstantTimeCompare(r.secret, secret) != 1 {
		return ErrEnrolOver
	}
	undo, err := s.try(name, source)
	if err != nil {
		return err
	}
	step, ok := totp.Verify(secret, code, s.Now(), 0)
	if !ok {
		return ErrEnrolCode
	}
	res, err := s.db.Exec(`UPDATE accounts SET totp_ok=1, totp_step=? WHERE name=? AND totp_ok=0 AND totp_secret IS ?`, step, name, secret)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrEnrolOver
	}
	undo()
	s.loggedIn(name, source)
	return nil
}

// ResetMFA removes the second factor; the next login enrols a new one. An
// account of an admin outside the gateway is bound anew then too (D361):
// the directory may have been replaced by another.
func (s *Store) ResetMFA(name string) error {
	res, err := s.db.Exec(`UPDATE accounts SET totp_secret=NULL, totp_ok=0, totp_step=0,
		iterations=CASE WHEN source<>'' THEN ? ELSE iterations END WHERE name=?`, s.Iterations, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Delete removes an account. The last superuser cannot be removed: a
// local account must always be able to administer the gateway.
func (s *Store) Delete(name string) error {
	r, err := s.get(name)
	if err != nil {
		return err
	}
	if r.Role == RoleSuperuser && r.Source == "" {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM accounts WHERE role=? AND source=''`, RoleSuperuser).Scan(&n); err != nil {
			return err
		}
		if n <= 1 {
			return ErrLast
		}
	}
	if _, err = s.db.Exec(`DELETE FROM accounts WHERE name=?`, name); err != nil {
		return err
	}
	if err := purgeKeys(s.db); err != nil {
		return err
	}
	// Somebody else may get the name.
	s.pairs.ForgetWith(name + "\x00")
	_, err = s.db.Exec(`DELETE FROM sources WHERE name=?`, name)
	return err
}

// Themes are the colour themes an account can choose; "" follows the
// system's light or dark.
var Themes = []string{"", "roswell", "daybreak", "forest", "graphite", "dusk"}

// Theme returns the colour theme an account has chosen.
func (s *Store) Theme(name string) string {
	var t string
	_ = s.db.QueryRow(`SELECT theme FROM accounts WHERE name=?`, name).Scan(&t)
	return t
}

// SetTheme stores the colour theme of an account.
func (s *Store) SetTheme(name, theme string) error {
	ok := false
	for _, t := range Themes {
		ok = ok || t == theme
	}
	if !ok {
		return fmt.Errorf("unknown theme %q", theme)
	}
	res, err := s.db.Exec(`UPDATE accounts SET theme=? WHERE name=?`, theme, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetRole changes an account's role. The last superuser keeps the role.
func (s *Store) SetRole(name, role string) error {
	if !validRole(role) {
		return fmt.Errorf("unknown role %q", role)
	}
	r, err := s.get(name)
	if err != nil {
		return err
	}
	if r.Source != "" {
		return ErrExternal
	}
	if r.Role == RoleSuperuser && role != RoleSuperuser {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM accounts WHERE role=? AND source=''`, RoleSuperuser).Scan(&n); err != nil {
			return err
		}
		if n <= 1 {
			return ErrLast
		}
	}
	if _, err = s.db.Exec(`UPDATE accounts SET role=? WHERE name=?`, role, name); err != nil {
		return err
	}
	return purgeKeys(s.db)
}
