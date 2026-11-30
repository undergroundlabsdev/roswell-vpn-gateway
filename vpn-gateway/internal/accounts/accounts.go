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
	"time"

	_ "github.com/mattn/go-sqlite3"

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

// Password and lockout rules.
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
	ErrLocked   = errors.New("the account is locked after too many failed logins; try again later")
	ErrExists   = errors.New("an account with that name exists already")
	ErrNotFound = errors.New("no account with that name")
	ErrLast     = errors.New("this is the last superuser account; it cannot be removed")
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
	Name     string
	Role     string
	MFA      bool // a second factor is enrolled and confirmed
	Created  time.Time
	Failures int
	Locked   time.Time // zero when not locked
	// MustChange: the password is one that was given out, not chosen: the
	// next login is for choosing another, and for nothing else (D253).
	MustChange bool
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

// The account every gateway starts with (D253). Its password is known to
// everybody, so the first login must replace it.
const (
	InitialName     = "admin"
	InitialPassword = "Roswell-1947"
)

// Store is the account database.
type Store struct {
	db *sql.DB
	// Now is the clock; tests replace it.
	Now func() time.Time
	// Iterations of PBKDF2 for new passwords. Tests lower it; an existing
	// password is always checked with the count it was stored with.
	Iterations int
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
	// Whether the password must be changed at the next login (D253), and
	// what the store remembers of itself.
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
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, Now: time.Now, Iterations: Iterations}, nil
}

// Seed gives a store that never had an account its first one: a superuser
// with the initial password, to be changed at the first login (D253). It
// does so once in a store's life: a store that has accounts, or had its
// first one before, is left alone, so the known password never comes back.
func (s *Store) Seed() (bool, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM meta WHERE key='seeded'`).Scan(&n); err != nil || n > 0 {
		return false, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM accounts`).Scan(&n); err != nil {
		return false, err
	}
	made := false
	if n == 0 {
		if err := s.Create(InitialName, RoleSuperuser, InitialPassword); err != nil {
			return false, err
		}
		if _, err := s.db.Exec(`UPDATE accounts SET must_change=1 WHERE name=?`, InitialName); err != nil {
			return false, err
		}
		made = true
	}
	_, err := s.db.Exec(`INSERT OR IGNORE INTO meta (key, value) VALUES ('seeded', '1')`)
	return made, err
}

// First gives a gateway being set up by the setup wizard its first
// account (D305): the superuser admin, with the password the admin chose
// there, which need not be changed at the first login. The initial
// password of D253 is then never in force. A store that has the account
// already, because a setup was undone and is run again, gets the new
// password. Seed afterwards makes nothing.
func (s *Store) First(password string) error {
	if password == InitialPassword {
		return errors.New("choose a password of your own, not the initial one")
	}
	err := s.Create(InitialName, RoleSuperuser, password)
	if errors.Is(err, ErrExists) {
		err = s.SetPassword(InitialName, password)
	}
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR IGNORE INTO meta (key, value) VALUES ('seeded', '1')`)
	return err
}

// SamePassword reports whether the password is the account's present one,
// without counting a failure when it is not.
func (s *Store) SamePassword(name, password string) bool {
	r, err := s.get(name)
	if err != nil {
		return false
	}
	h, err := s.derive(password, r.salt, r.iter)
	return err == nil && subtle.ConstantTimeCompare(h, r.hash) == 1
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
		return errors.New("the name must start with a lower-case letter and hold lower-case letters, digits, dot, dash and underscore, 32 at most")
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
var ErrExternal = errors.New("this admin is known to a server outside the gateway: the password and the role are set there")

// External records an admin a directory has just accepted, with the role
// it gave (D279): a new account without a password, or the role of the
// one there is. An account of the gateway's own with that name stays what
// it is, and is an error here: such a name is never asked of a directory.
func (s *Store) External(name, role, source string) (Account, error) {
	if !reExternal.MatchString(name) {
		return Account{}, errors.New("the name holds characters, or is longer, than an admin's name can be here")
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
		salt, hash := make([]byte, saltBytes), make([]byte, keyBytes)
		if _, err := rand.Read(salt); err != nil {
			return Account{}, err
		}
		if _, err := rand.Read(hash); err != nil {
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
	}
	return s.Get(name)
}

// LoginDone clears the failure count of an account whose login has just
// succeeded without a code of the gateway's: an admin of a directory or
// a server who is asked no second factor here.
func (s *Store) LoginDone(name string) {
	_, _ = s.db.Exec(`UPDATE accounts SET failures=0, locked_until=0 WHERE name=?`, name)
}

// ExternalFailed counts a login the directory refused against the account
// there is for that admin, as a wrong password is counted.
func (s *Store) ExternalFailed(name string) {
	if r, err := s.get(name); err == nil && r.Source != "" {
		s.fail(r)
	}
}

// SetPassword replaces an account's password and unlocks it.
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
	res, err := s.db.Exec(`UPDATE accounts SET salt=?, hash=?, iterations=?, failures=0, locked_until=0, must_change=0 WHERE name=?`,
		salt, hash, s.Iterations, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

type row struct {
	Account
	salt, hash, secret []byte
	iter               int
	step               int64
}

func (s *Store) get(name string) (*row, error) {
	var r row
	var created, locked int64
	var ok, must int
	err := s.db.QueryRow(`SELECT name, role, salt, hash, iterations, totp_secret, totp_ok, totp_step, failures, locked_until, created, must_change, source
		FROM accounts WHERE name=?`, name).Scan(&r.Name, &r.Role, &r.salt, &r.hash, &r.iter, &r.secret, &ok, &r.step, &r.Failures, &locked, &created, &must, &r.Source)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.MFA, r.Created, r.MustChange = ok == 1, time.Unix(created, 0), must == 1
	if locked > s.Now().Unix() {
		r.Locked = time.Unix(locked, 0)
	}
	return &r, nil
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

func (s *Store) fail(r *row) {
	if r != nil {
		s.count(r.Name)
	}
}

// count adds a failure to an account in one statement, and locks the
// account at MaxFailures. It reports false when the account is locked
// already (or there is none), and then counts nothing.
//
// An attempt is counted before it is checked, and taken back if it
// succeeds (uncount): logins sent at the same moment cannot all be
// checked against a count that none of them has raised yet.
func (s *Store) count(name string) bool {
	now := s.Now().Unix()
	res, err := s.db.Exec(`UPDATE accounts SET failures=failures+1,
		locked_until=CASE WHEN failures+1>=? THEN ? ELSE 0 END
		WHERE name=? AND locked_until<=?`, MaxFailures, s.Now().Add(LockoutPeriod).Unix(), name, now)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// uncount takes back the failure count added for an attempt that
// succeeded, and the lock it may have set: the account was not locked
// when the attempt was counted.
func (s *Store) uncount(name string) {
	_, _ = s.db.Exec(`UPDATE accounts SET failures=MAX(failures-1, 0), locked_until=0 WHERE name=?`, name)
}

// CheckPasswordOf checks the first factor. A wrong name costs the same
// time as a wrong password, and gets the same answer.
func (s *Store) CheckPasswordOf(name, password string) (Account, error) {
	r, err := s.get(name)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Account{}, err
	}
	if r == nil || !r.Locked.IsZero() || !s.count(r.Name) {
		// Spend the time a real check takes: a locked account and a
		// wrong name look like a wrong password from outside.
		_, _ = s.derive(password, make([]byte, saltBytes), s.Iterations)
		if r != nil {
			return Account{}, ErrLocked
		}
		return Account{}, ErrLogin
	}
	got, derr := s.derive(password, r.salt, r.iter)
	// An admin of a directory has no password here (D279).
	if derr != nil || r.Source != "" || subtle.ConstantTimeCompare(got, r.hash) != 1 {
		return Account{}, ErrLogin
	}
	s.uncount(r.Name)
	return r.Account, nil
}

// CheckCode checks the second factor of an account whose password was just
// checked, and completes the login: the failure count is cleared.
func (s *Store) CheckCode(name, code string) error {
	r, err := s.get(name)
	if err != nil {
		return ErrLogin
	}
	if !r.MFA || len(r.secret) == 0 {
		return errors.New("no second factor is enrolled")
	}
	if !r.Locked.IsZero() || !s.count(name) {
		return ErrLocked
	}
	step, ok := totp.Verify(r.secret, code, s.Now(), r.step)
	if !ok {
		return ErrLogin
	}
	// The step is stored only if it is later than the one stored: of two
	// logins with the same code at the same moment, one succeeds.
	res, err := s.db.Exec(`UPDATE accounts SET totp_step=?, failures=0, locked_until=0 WHERE name=? AND totp_step<?`, step, name, step)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLogin
	}
	return nil
}

// StartEnrolment gives the account a new second-factor secret, not yet in
// force, and returns it for the admin's authenticator app.
func (s *Store) StartEnrolment(name string) ([]byte, error) {
	secret, err := totp.NewSecret()
	if err != nil {
		return nil, err
	}
	res, err := s.db.Exec(`UPDATE accounts SET totp_secret=?, totp_ok=0, totp_step=0 WHERE name=?`, secret, name)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return secret, nil
}

// ConfirmEnrolment puts the second factor in force once the admin has
// shown, with a code, that the authenticator app has the secret.
func (s *Store) ConfirmEnrolment(name, code string) error {
	r, err := s.get(name)
	if err != nil {
		return err
	}
	if len(r.secret) == 0 {
		return errors.New("no enrolment was started")
	}
	step, ok := totp.Verify(r.secret, code, s.Now(), 0)
	if !ok {
		return errors.New("that code is not right; check the time on both devices and try again")
	}
	_, err = s.db.Exec(`UPDATE accounts SET totp_ok=1, totp_step=?, failures=0, locked_until=0 WHERE name=?`, step, name)
	return err
}

// ResetMFA removes the second factor; the next login enrols a new one.
func (s *Store) ResetMFA(name string) error {
	res, err := s.db.Exec(`UPDATE accounts SET totp_secret=NULL, totp_ok=0, totp_step=0 WHERE name=?`, name)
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
	_, err = s.db.Exec(`DELETE FROM accounts WHERE name=?`, name)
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
	_, err = s.db.Exec(`UPDATE accounts SET role=? WHERE name=?`, role, name)
	return err
}
