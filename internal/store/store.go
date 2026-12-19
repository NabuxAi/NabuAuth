// Package store owns the NabuAuth database: schema, users, OAuth clients,
// codes, tokens, sessions and the wallet ledger.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver "pgx"

	"nabuauth/internal/crmintake"
)

//go:embed schema.sql
var schemaSQL string

// ErrNotFound is returned by every lookup that finds nothing, so callers can
// tell "no such row" apart from "the database is broken".
var ErrNotFound = errors.New("not found")

// ErrDuplicate is returned when a unique constraint rejects a write (a taken
// email, a replayed idempotency key).
var ErrDuplicate = errors.New("duplicate")

// ErrInsufficientFunds is returned when a debit would overdraw the wallet.
var ErrInsufficientFunds = errors.New("insufficient funds")

// ErrReplayed is returned when a refresh token that was already rotated out is
// presented again. Distinct from ErrNotFound because it means something went
// wrong that an operator should hear about: a token leaked, and the whole
// family has just been revoked in response.
var ErrReplayed = errors.New("refresh token replayed")

// Store is the database handle plus the queries NabuAuth needs.
type Store struct {
	db *sql.DB

	// reportSignups queues a NabuCRM signup report with every account
	// CreateUser makes; onReportError hears one that could not be queued.
	reportSignups bool
	onReportError func(error)
}

// Open connects to Postgres and applies the schema.
func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(time.Hour)

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	if _, err := db.ExecContext(ctx, schemaSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close releases the connection pool.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the raw handle for tests and one-off maintenance queries.
func (s *Store) DB() *sql.DB { return s.db }

func isUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// Lists are stored as delimited TEXT rather than Postgres arrays: scopes are
// space-delimited in the OAuth wire format already, so the column matches what
// goes over HTTP and no driver-specific array encoding sits in between.

// JoinList encodes a list for storage.
func JoinList(items []string) string { return strings.Join(items, " ") }

// SplitList decodes a stored list. Always returns non-nil for an empty value so
// callers can range over it without a check.
func SplitList(s string) []string {
	f := strings.Fields(s)
	if f == nil {
		return []string{}
	}
	return f
}

// ---------------------------------------------------------------- users

// User is an ecosystem account.
type User struct {
	ID           int64
	Name         string
	Email        string
	Phone        string
	Username     string
	PasswordHash string
	AvatarURL    string
	IsActive     bool
	IsAdmin      bool
	// EmailVerified reports whether email_verified_at is set. It turns true when
	// an address proves itself by a one-time code sent to it; an account that
	// only ever used a password stays false, and the id_token says so rather
	// than claiming otherwise.
	EmailVerified bool
	// PhoneVerified reports whether the number was proved by a one-time code
	// sent to it. Unlike the email flag this one is really set, by the phone
	// sign-in door, so an app that reads it hears something that happened.
	PhoneVerified bool
	// PasswordSet reports whether the owner knows the password: they chose it,
	// or were shown it once. False for an account made by a phone, email-code
	// or provider sign-in, whose stored hash is of a random string.
	PasswordSet bool
	// TelegramID is the Telegram account that signs in here, or 0.
	TelegramID       int64
	TelegramUsername string
	CreatedAt        time.Time
}

type scanner interface{ Scan(...any) error }

const userColumns = `id, name, COALESCE(email, ''), COALESCE(phone, ''), COALESCE(username, ''), password_hash, COALESCE(avatar_url, ''), is_active, is_admin, email_verified_at IS NOT NULL, phone_verified_at IS NOT NULL, password_set_at IS NOT NULL, COALESCE(telegram_id, 0), COALESCE(telegram_username, ''), created_at`

// userColumnsQualified is the same list with a table alias, for queries that
// join sessions to users.
const userColumnsQualified = `u.id, u.name, COALESCE(u.email, ''), COALESCE(u.phone, ''), COALESCE(u.username, ''), u.password_hash, COALESCE(u.avatar_url, ''), u.is_active, u.is_admin, u.email_verified_at IS NOT NULL, u.phone_verified_at IS NOT NULL, u.password_set_at IS NOT NULL, COALESCE(u.telegram_id, 0), COALESCE(u.telegram_username, ''), u.created_at`

func scanUser(row scanner) (User, error) {
	var u User
	if err := row.Scan(&u.ID, &u.Name, &u.Email, &u.Phone, &u.Username, &u.PasswordHash, &u.AvatarURL, &u.IsActive, &u.IsAdmin, &u.EmailVerified, &u.PhoneVerified, &u.PasswordSet, &u.TelegramID, &u.TelegramUsername, &u.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, err
	}
	return u, nil
}

// CreateUser inserts an account and opens its wallet in one transaction, so a
// user can never exist without somewhere to hold credit. passwordKnown says
// whether anyone will ever know the password behind passwordHash: true when
// the person typed it or was shown it, false for the doors that store a random
// one (see User.PasswordSet).
func (s *Store) CreateUser(ctx context.Context, name, email, phone, passwordHash string, isAdmin, passwordKnown bool) (User, error) {
	return s.createUser(ctx, NewUser{Name: name, Email: email, Phone: phone, PasswordHash: passwordHash, IsAdmin: isAdmin, PasswordKnown: passwordKnown})
}

// NewUser is everything an account can be created with.
type NewUser struct {
	Name, Email, Phone, PasswordHash, AvatarURL string
	IsAdmin, PasswordKnown                      bool
	TelegramID                                  int64
	TelegramUsername                            string
}

// CreateTelegramUser makes the account a Telegram sign-in opens when no account
// is connected to that Telegram account yet — in the same transaction as the
// wallet, so it never exists without one or without its Telegram id.
func (s *Store) CreateTelegramUser(ctx context.Context, nu NewUser) (User, error) {
	return s.createUser(ctx, nu)
}

func (s *Store) createUser(ctx context.Context, nu NewUser) (User, error) {
	name, phone, passwordHash, isAdmin, passwordKnown := nu.Name, nu.Phone, nu.PasswordHash, nu.IsAdmin, nu.PasswordKnown
	email := strings.ToLower(strings.TrimSpace(nu.Email))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()

	// An account can be identified by either a mail address or a phone number,
	// so both columns are NULL rather than empty when unused: '' would collide
	// on the unique index the moment a second such account is made.
	var phoneArg, emailArg any
	if phone = strings.TrimSpace(phone); phone != "" {
		phoneArg = phone
	}
	if email != "" {
		emailArg = email
	}
	u, err := scanUser(tx.QueryRowContext(ctx,
		`INSERT INTO users (name, email, phone, password_hash, is_admin, password_set_at, avatar_url, telegram_id, telegram_username)
		 VALUES ($1, $2, $3, $4, $5, CASE WHEN $6 THEN now() END, NULLIF($7, ''), NULLIF($8, 0), NULLIF($9, '')) RETURNING `+userColumns,
		name, emailArg, phoneArg, passwordHash, isAdmin, passwordKnown, nu.AvatarURL, nu.TelegramID, nu.TelegramUsername))
	if err != nil {
		if isUnique(err) {
			return User{}, ErrDuplicate
		}
		return User{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO wallets (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING`, u.ID); err != nil {
		return User{}, err
	}
	s.queueSignup(ctx, tx, u)
	return u, tx.Commit()
}

// UserByEmail looks an account up by its (case-insensitive) email.
func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		// Phone-only accounts have no address. Looking one up with the empty
		// string must find nothing rather than whichever of them sorts first.
		return User{}, ErrNotFound
	}
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE email = $1`, email))
}

// UserByTelegramID looks an account up by the Telegram account connected to it.
func (s *Store) UserByTelegramID(ctx context.Context, id int64) (User, error) {
	if id == 0 {
		return User{}, ErrNotFound
	}
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE telegram_id = $1`, id))
}

// LinkTelegram connects a Telegram account to this one. ErrDuplicate when that
// Telegram account already opens a different Nabu account.
func (s *Store) LinkTelegram(ctx context.Context, userID, telegramID int64, username string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET telegram_id = $2, telegram_username = NULLIF($3, ''), updated_at = now() WHERE id = $1`, userID, telegramID, username)
	if isUnique(err) {
		return ErrDuplicate
	}
	return err
}

// UnlinkTelegram disconnects whichever Telegram account opens this one.
func (s *Store) UnlinkTelegram(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET telegram_id = NULL, telegram_username = NULL, updated_at = now() WHERE id = $1`, userID)
	return err
}

// UserByPhone looks an account up by its stored number. The argument is E.164
// with a leading '+', which is the one canonical form written to the column.
func (s *Store) UserByPhone(ctx context.Context, phone string) (User, error) {
	if phone = strings.TrimSpace(phone); phone == "" {
		return User{}, ErrNotFound
	}
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE phone = $1`, phone))
}

// UserByUsername looks an account up by its handle, without regard to case —
// the unique index is on lower(username), so this has to match it or two rows
// could answer to the same typed name.
func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" {
		return User{}, ErrNotFound
	}
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE lower(username) = $1`, username))
}

// SetUsername claims a handle for an account, or clears it when given "".
func (s *Store) SetUsername(ctx context.Context, id int64, username string) error {
	username = strings.ToLower(strings.TrimSpace(username))
	var arg any
	if username != "" {
		arg = username
	}
	_, err := s.db.ExecContext(ctx, `UPDATE users SET username = $2, updated_at = now() WHERE id = $1`, id, arg)
	if isUnique(err) {
		return ErrDuplicate
	}
	return err
}

// MarkPhoneVerified records that a code sent to this account's number came back.
func (s *Store) MarkPhoneVerified(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET phone_verified_at = now(), updated_at = now() WHERE id = $1`, id)
	return err
}

// MarkEmailVerified records that a code sent to this account's address came
// back — the first thing that actually proves a mailbox, which is why the claim
// stays false until it happens.
func (s *Store) MarkEmailVerified(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET email_verified_at = now(), updated_at = now() WHERE id = $1`, id)
	return err
}

// UserByID looks an account up by primary key.
func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1`, id))
}

// UpdateProfile changes the display name, phone and avatar of an account.
func (s *Store) UpdateProfile(ctx context.Context, id int64, name, phone, avatarURL string) error {
	var phoneArg any
	if phone = strings.TrimSpace(phone); phone != "" {
		phoneArg = phone
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET name = $2, phone = $3, avatar_url = NULLIF($4, ''), updated_at = now() WHERE id = $1`,
		id, name, phoneArg, avatarURL)
	if isUnique(err) {
		return ErrDuplicate
	}
	return err
}

// SetPassword replaces the stored password hash with one its owner knows.
func (s *Store) SetPassword(ctx context.Context, id int64, hash string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = $2, password_set_at = now(), updated_at = now() WHERE id = $1`, id, hash)
	return err
}

// ChangePassword is the owner changing their own password from a signed-in
// browser. In one transaction: the new hash, every other browser session
// signed out, and every app's refresh token revoked — a password changed
// because somebody else got in has to end that somebody's access too, not
// just at the next sign-in. The browser that made the change (keepSession)
// stays signed in.
func (s *Store) ChangePassword(ctx context.Context, id int64, hash, keepSession string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = $2, password_set_at = now(), updated_at = now() WHERE id = $1`, id, hash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, id, keepSession); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE oauth_refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// CountUsers reports how many accounts exist; used to decide whether the first
// registration should be granted admin.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// ---------------------------------------------------------------- phone codes

// PhoneCode is a one-time code waiting to be typed back.
type PhoneCode struct {
	Phone     string
	CodeHash  string
	Attempts  int
	SentAt    time.Time
	ExpiresAt time.Time
}

// MaxPhoneCodeAttempts is how many wrong guesses one code tolerates before it
// is spent. Six digits is a million possibilities, which is plenty against a
// human and nothing against a script, so the count — not the length — is what
// keeps the code from being enumerable inside its five minutes.
const MaxPhoneCodeAttempts = 5

// SavePhoneCode stores the hash of a freshly sent code, replacing whatever was
// outstanding for that number so a resend cannot leave two codes live at once.
// Replacing also resets the attempt count, which is why a resend is throttled
// separately: otherwise it would be a way to buy unlimited guesses.
func (s *Store) SavePhoneCode(ctx context.Context, phone, codeHash string, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO phone_codes (phone, code_hash, attempts, sent_at, expires_at)
		VALUES ($1, $2, 0, now(), $3)
		ON CONFLICT (phone) DO UPDATE SET
			code_hash = EXCLUDED.code_hash,
			attempts = 0,
			sent_at = now(),
			expires_at = EXCLUDED.expires_at`,
		phone, codeHash, expiresAt)
	return err
}

// PhoneCode returns the outstanding code for a number, expired or not. The
// caller decides what an expired one means, so that "there was never a code"
// and "the code ran out" can be answered with the same sentence.
func (s *Store) PhoneCode(ctx context.Context, phone string) (PhoneCode, error) {
	var c PhoneCode
	err := s.db.QueryRowContext(ctx,
		`SELECT phone, code_hash, attempts, sent_at, expires_at FROM phone_codes WHERE phone = $1`, phone).
		Scan(&c.Phone, &c.CodeHash, &c.Attempts, &c.SentAt, &c.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return PhoneCode{}, ErrNotFound
	}
	return c, err
}

// BumpPhoneCodeAttempts counts a wrong guess and reports how many have been
// made. The count is in the database rather than in memory so restarting the
// process does not hand a guesser a fresh budget.
func (s *Store) BumpPhoneCodeAttempts(ctx context.Context, phone string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`UPDATE phone_codes SET attempts = attempts + 1 WHERE phone = $1 RETURNING attempts`, phone).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return n, err
}

// DeletePhoneCode spends a code. Like consuming an authorization code, this is
// what makes replaying one useless.
func (s *Store) DeletePhoneCode(ctx context.Context, phone string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM phone_codes WHERE phone = $1`, phone)
	return err
}

// ---------------------------------------------------------------- email codes

// EmailCode is a one-time code waiting to be typed back.
type EmailCode struct {
	Email     string
	CodeHash  string
	Attempts  int
	SentAt    time.Time
	ExpiresAt time.Time
}

// MaxEmailCodeAttempts is how many wrong guesses one code tolerates before it
// is spent. Six digits is a million possibilities, which is plenty against a
// human and nothing against a script, so the count — not the length — is what
// keeps the code from being enumerable inside its five minutes.
const MaxEmailCodeAttempts = 5

// SaveEmailCode stores the hash of a freshly sent code, replacing whatever was
// outstanding for that address so a resend cannot leave two codes live at once.
// Replacing also resets the attempt count, which is why a resend is throttled
// separately: otherwise it would be a way to buy unlimited guesses.
func (s *Store) SaveEmailCode(ctx context.Context, email, codeHash string, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO email_codes (email, code_hash, attempts, sent_at, expires_at)
		VALUES ($1, $2, 0, now(), $3)
		ON CONFLICT (email) DO UPDATE SET
			code_hash = EXCLUDED.code_hash,
			attempts = 0,
			sent_at = now(),
			expires_at = EXCLUDED.expires_at`,
		email, codeHash, expiresAt)
	return err
}

// EmailCode returns the outstanding code for an address, expired or not. The
// caller decides what an expired one means, so that "there was never a code"
// and "the code ran out" can be answered with the same sentence.
func (s *Store) EmailCode(ctx context.Context, email string) (EmailCode, error) {
	var c EmailCode
	err := s.db.QueryRowContext(ctx,
		`SELECT email, code_hash, attempts, sent_at, expires_at FROM email_codes WHERE email = $1`, email).
		Scan(&c.Email, &c.CodeHash, &c.Attempts, &c.SentAt, &c.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return EmailCode{}, ErrNotFound
	}
	return c, err
}

// BumpEmailCodeAttempts counts a wrong guess and reports how many have been
// made. The count is in the database rather than in memory so restarting the
// process does not hand a guesser a fresh budget.
func (s *Store) BumpEmailCodeAttempts(ctx context.Context, email string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`UPDATE email_codes SET attempts = attempts + 1 WHERE email = $1 RETURNING attempts`, email).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return n, err
}

// DeleteEmailCode spends a code. Like consuming an authorization code, this is
// what makes replaying one useless.
func (s *Store) DeleteEmailCode(ctx context.Context, email string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM email_codes WHERE email = $1`, email)
	return err
}

// ---------------------------------------------------------------- clients

// Client is a registered ecosystem application.
type Client struct {
	ClientID       string
	Name           string
	Description    string
	Icon           string
	AppURL         string
	Badge          string
	SecretHash     string
	RedirectURIs   []string
	Scopes         []string
	IsConfidential bool
	IsListed       bool
}

// AllowsRedirect reports whether uri is one of the client's registered redirect
// URIs. Exact match only: prefix matching is how open redirectors happen.
func (c Client) AllowsRedirect(uri string) bool {
	for _, u := range c.RedirectURIs {
		if u == uri {
			return true
		}
	}
	return false
}

// RedirectIsInterceptable reports whether a redirect URI can be claimed by
// something other than the registered app. An https URL is bound to a
// hostname the app proved it controls. A custom scheme (`rasad://oauth`) is
// registered by whichever app on the device asks first, and loopback http is
// answered by whichever process is listening on that port — so on either the
// authorization code can be read by a bystander, and the client secret held
// somewhere else does not help, because the bystander hands the same code to
// the same backend. PKCE is what closes that, so the server insists on it for
// these redirects whether or not the client is confidential.
func RedirectIsInterceptable(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return true
	}
	return !strings.EqualFold(u.Scheme, "https")
}

// AllowsScope reports whether the client may request a scope. An empty scope
// list means the client is restricted to the server defaults.
func (c Client) AllowsScope(scope string) bool {
	for _, s := range c.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

const clientColumns = `client_id, name, description, icon, app_url, badge, secret_hash, redirect_uris, scopes, is_confidential, is_listed`

func scanClient(row scanner) (Client, error) {
	var c Client
	var redirects, scopes string
	err := row.Scan(&c.ClientID, &c.Name, &c.Description, &c.Icon, &c.AppURL, &c.Badge, &c.SecretHash,
		&redirects, &scopes, &c.IsConfidential, &c.IsListed)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Client{}, ErrNotFound
		}
		return Client{}, err
	}
	c.RedirectURIs = SplitList(redirects)
	c.Scopes = SplitList(scopes)
	return c, nil
}

// UpsertClient registers or updates an app. The secret hash is only overwritten
// when a new one is supplied, so restarting without the secret env var set does
// not silently lock an app out.
func (s *Store) UpsertClient(ctx context.Context, c Client) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oauth_clients (client_id, name, description, icon, app_url, badge, secret_hash, redirect_uris, scopes, is_confidential, is_listed)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (client_id) DO UPDATE SET
			name = EXCLUDED.name,
			description = EXCLUDED.description,
			icon = EXCLUDED.icon,
			app_url = EXCLUDED.app_url,
			badge = EXCLUDED.badge,
			secret_hash = CASE WHEN EXCLUDED.secret_hash = '' THEN oauth_clients.secret_hash ELSE EXCLUDED.secret_hash END,
			redirect_uris = EXCLUDED.redirect_uris,
			scopes = EXCLUDED.scopes,
			is_confidential = EXCLUDED.is_confidential,
			is_listed = EXCLUDED.is_listed,
			updated_at = now()`,
		c.ClientID, c.Name, c.Description, c.Icon, c.AppURL, c.Badge, c.SecretHash,
		JoinList(c.RedirectURIs), JoinList(c.Scopes), c.IsConfidential, c.IsListed)
	return err
}

// ClientByID returns a registered app.
func (s *Store) ClientByID(ctx context.Context, clientID string) (Client, error) {
	return scanClient(s.db.QueryRowContext(ctx, `SELECT `+clientColumns+` FROM oauth_clients WHERE client_id = $1`, clientID))
}

// ListedClients returns the apps shown in the account dashboard launcher.
func (s *Store) ListedClients(ctx context.Context) ([]Client, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+clientColumns+` FROM oauth_clients WHERE is_listed ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- auth codes

// Code is a pending authorization code grant.
type Code struct {
	ClientID        string
	UserID          int64
	RedirectURI     string
	Scopes          []string
	CodeChallenge   string
	ChallengeMethod string
	Nonce           string
}

// SaveCode stores a hashed authorization code with its expiry.
func (s *Store) SaveCode(ctx context.Context, hash string, c Code, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, scopes, code_challenge, challenge_method, nonce, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		hash, c.ClientID, c.UserID, c.RedirectURI, JoinList(c.Scopes), c.CodeChallenge, c.ChallengeMethod, c.Nonce, expiresAt)
	return err
}

// ConsumeCode atomically marks a code used and returns it. A second call for the
// same code returns ErrNotFound, which is what makes a replayed code useless.
func (s *Store) ConsumeCode(ctx context.Context, hash string) (Code, error) {
	var c Code
	var scopes string
	err := s.db.QueryRowContext(ctx, `
		UPDATE oauth_codes SET consumed_at = now()
		WHERE code_hash = $1 AND consumed_at IS NULL AND expires_at > now()
		RETURNING client_id, user_id, redirect_uri, scopes, code_challenge, challenge_method, nonce`, hash).
		Scan(&c.ClientID, &c.UserID, &c.RedirectURI, &scopes, &c.CodeChallenge, &c.ChallengeMethod, &c.Nonce)
	if errors.Is(err, sql.ErrNoRows) {
		return Code{}, ErrNotFound
	}
	c.Scopes = SplitList(scopes)
	return c, err
}

// ---------------------------------------------------------------- refresh tokens

// RefreshToken is a stored refresh grant.
type RefreshToken struct {
	ClientID string
	UserID   int64
	Scopes   []string
	// FamilyID ties every token rotated out of one login together. Empty only
	// for rows written before the column existed.
	FamilyID string
}

// SaveRefreshToken stores a hashed refresh token. familyID is the root token's
// hash: pass "" when this token starts a new family and it roots itself.
func (s *Store) SaveRefreshToken(ctx context.Context, hash string, t RefreshToken, expiresAt time.Time) error {
	family := t.FamilyID
	if family == "" {
		family = hash
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, scopes, expires_at, family_id) VALUES ($1, $2, $3, $4, $5, $6)`,
		hash, t.ClientID, t.UserID, JoinList(t.Scopes), expiresAt, family)
	return err
}

// ConsumeRefreshToken revokes a refresh token and returns it, so the caller can
// issue a replacement. Rotation means a stolen refresh token works at most once.
//
// Rotation alone is not enough, though. When a rotated token comes back a second
// time, two parties hold tokens descended from one login and the server cannot
// tell which of them is the thief — so it revokes the whole family and makes
// both re-authenticate, which is what RFC 9700 §4.14.2 asks for. Refusing the
// replay while leaving its successor alive would only lock out whoever arrived
// second, and that is as likely to be the legitimate client as the attacker.
func (s *Store) ConsumeRefreshToken(ctx context.Context, hash string) (RefreshToken, error) {
	var t RefreshToken
	var scopes string
	var family sql.NullString
	err := s.db.QueryRowContext(ctx, `
		UPDATE oauth_refresh_tokens SET revoked_at = now()
		WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now()
		RETURNING client_id, user_id, scopes, family_id`, hash).
		Scan(&t.ClientID, &t.UserID, &scopes, &family)
	if errors.Is(err, sql.ErrNoRows) {
		if replayed, rerr := s.revokeFamilyOfReplayedToken(ctx, hash); rerr == nil && replayed {
			return RefreshToken{}, ErrReplayed
		}
		return RefreshToken{}, ErrNotFound
	}
	t.Scopes = SplitList(scopes)
	t.FamilyID = family.String
	return t, err
}

// revokeFamilyOfReplayedToken reports whether the hash belongs to a token we
// once issued and have already revoked — a replay — and if so kills every other
// live token from the same login. An unknown hash is not a replay: it is a
// guess, and revoking anything on a guess would hand anyone a way to sign other
// people out.
func (s *Store) revokeFamilyOfReplayedToken(ctx context.Context, hash string) (bool, error) {
	var family sql.NullString
	var clientID string
	var userID int64
	err := s.db.QueryRowContext(ctx,
		`SELECT family_id, client_id, user_id FROM oauth_refresh_tokens WHERE token_hash = $1`, hash).
		Scan(&family, &clientID, &userID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	if family.Valid && family.String != "" {
		_, err = s.db.ExecContext(ctx,
			`UPDATE oauth_refresh_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL`,
			family.String)
		return true, err
	}
	// Issued before families existed, so the descendants cannot be identified.
	// Revoking this client's tokens for this user is broader than necessary but
	// errs the safe way, and the set shrinks to nothing as old tokens expire.
	_, err = s.db.ExecContext(ctx,
		`UPDATE oauth_refresh_tokens SET revoked_at = now() WHERE client_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
		clientID, userID)
	return true, err
}

// RevokeRefreshToken marks a single refresh token revoked, ignoring unknown
// tokens (RFC 7009 requires revocation to succeed regardless).
func (s *Store) RevokeRefreshToken(ctx context.Context, hash, clientID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE oauth_refresh_tokens SET revoked_at = now() WHERE token_hash = $1 AND client_id = $2 AND revoked_at IS NULL`, hash, clientID)
	return err
}

func (s *Store) RevokeAccessToken(ctx context.Context, hash string, expires time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM oauth_revoked_access_tokens WHERE expires_at <= now()`); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO oauth_revoked_access_tokens(token_hash,expires_at) VALUES ($1,$2) ON CONFLICT DO NOTHING`, hash, expires)
	return err
}

func (s *Store) AccessTokenRevoked(ctx context.Context, hash string) (bool, error) {
	var revoked bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM oauth_revoked_access_tokens WHERE token_hash=$1 AND expires_at>now())`, hash).Scan(&revoked)
	return revoked, err
}

// RevokeUserTokens revokes every refresh token of a user, for "sign out
// everywhere" and after a password change.
func (s *Store) RevokeUserTokens(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE oauth_refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return err
}

// ---------------------------------------------------------------- sessions

// CreateSession stores a browser session for the NabuAuth UI itself.
func (s *Store) CreateSession(ctx context.Context, hash string, userID int64, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)`, hash, userID, expiresAt)
	return err
}

// SessionUser resolves a session cookie to its account.
func (s *Store) SessionUser(ctx context.Context, hash string) (User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userColumnsQualified+` FROM sessions s JOIN users u ON u.id = s.user_id
		 WHERE s.token_hash = $1 AND s.expires_at > now() AND u.is_active`, hash))
}

// SessionStartedAt is when a browser session was signed in, which decides
// whether it still counts as a fresh proof of who is at the keyboard.
func (s *Store) SessionStartedAt(ctx context.Context, hash string) (time.Time, error) {
	var at time.Time
	err := s.db.QueryRowContext(ctx, `SELECT created_at FROM sessions WHERE token_hash = $1 AND expires_at > now()`, hash).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrNotFound
	}
	return at, err
}

// RevokeUserSessions signs a user out of every browser. Used by a password
// reset, which must not leave an attacker's existing session alive.
func (s *Store) RevokeUserSessions(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID)
	return err
}

// DeleteSession signs a browser out.
func (s *Store) DeleteSession(ctx context.Context, hash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = $1`, hash)
	return err
}

// ---------------------------------------------------------------- consent

// GrantedScopes returns the scopes a user has already approved for a client.
func (s *Store) GrantedScopes(ctx context.Context, userID int64, clientID string) ([]string, error) {
	var scopes string
	err := s.db.QueryRowContext(ctx, `SELECT scopes FROM oauth_consents WHERE user_id = $1 AND client_id = $2`, userID, clientID).Scan(&scopes)
	if errors.Is(err, sql.ErrNoRows) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	return SplitList(scopes), nil
}

// HasConsent reports whether every requested scope was already approved.
func (s *Store) HasConsent(ctx context.Context, userID int64, clientID string, scopes []string) (bool, error) {
	granted, err := s.GrantedScopes(ctx, userID, clientID)
	if err != nil {
		return false, err
	}
	have := make(map[string]bool, len(granted))
	for _, g := range granted {
		have[g] = true
	}
	for _, want := range scopes {
		if !have[want] {
			return false, nil
		}
	}
	return true, nil
}

// SaveConsent records the union of previously and newly granted scopes.
func (s *Store) SaveConsent(ctx context.Context, userID int64, clientID string, scopes []string) error {
	granted, err := s.GrantedScopes(ctx, userID, clientID)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(granted)+len(scopes))
	merged := make([]string, 0, len(granted)+len(scopes))
	for _, s := range append(granted, scopes...) {
		if !seen[s] {
			seen[s] = true
			merged = append(merged, s)
		}
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO oauth_consents (user_id, client_id, scopes) VALUES ($1, $2, $3)
		ON CONFLICT (user_id, client_id) DO UPDATE SET scopes = EXCLUDED.scopes`,
		userID, clientID, JoinList(merged))
	return err
}

// RevokeConsent forgets an app's approval and kills its refresh tokens.
func (s *Store) RevokeConsent(ctx context.Context, userID int64, clientID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_consents WHERE user_id = $1 AND client_id = $2`, userID, clientID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE oauth_refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
		userID, clientID); err != nil {
		return err
	}
	return tx.Commit()
}

// ConsentedClients lists the apps a user has approved.
func (s *Store) ConsentedClients(ctx context.Context, userID int64) (map[string][]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT client_id, scopes FROM oauth_consents WHERE user_id = $1`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var id, scopes string
		if err := rows.Scan(&id, &scopes); err != nil {
			return nil, err
		}
		out[id] = SplitList(scopes)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- wallet

// Wallet is a user's prepaid balance.
type Wallet struct {
	ID           int64
	UserID       int64
	BalanceCents int64
	Currency     string
}

// Transaction is one ledger entry.
type Transaction struct {
	ID                int64
	Type              string
	AmountCents       int64
	BalanceAfterCents int64
	Description       string
	Meta              map[string]any
	CreatedAt         time.Time
}

// WalletFor returns the user's wallet, creating it if an older account predates
// the wallet table.
func (s *Store) WalletFor(ctx context.Context, userID int64) (Wallet, error) {
	var w Wallet
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO wallets (user_id) VALUES ($1)
		ON CONFLICT (user_id) DO UPDATE SET updated_at = wallets.updated_at
		RETURNING id, user_id, balance_cents, currency`, userID).
		Scan(&w.ID, &w.UserID, &w.BalanceCents, &w.Currency)
	if err != nil {
		return Wallet{}, err
	}
	return w, nil
}

// ReadWalletFor returns a user's wallet without creating one.
//
// WalletFor above is an upsert — it exists so that an account predating the
// wallet table gets a row the first time money moves. That makes it wrong for a
// reader: asking "what is this user's balance?" would create the row, and asking
// about an id that does not exist would create one for it too.
//
// Returns ErrNotFound when the user has no wallet yet, which a reader should
// report as "no wallet" rather than as a zero balance the caller believes in.
func (s *Store) ReadWalletFor(ctx context.Context, userID int64) (Wallet, error) {
	var w Wallet
	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, balance_cents, currency
		FROM wallets WHERE user_id = $1`, userID).
		Scan(&w.ID, &w.UserID, &w.BalanceCents, &w.Currency)
	if errors.Is(err, sql.ErrNoRows) {
		return Wallet{}, ErrNotFound
	}
	if err != nil {
		return Wallet{}, err
	}
	return w, nil
}

// Adjust moves money in or out of a wallet and writes the ledger entry, under a
// row lock so two concurrent debits cannot both read the same balance.
//
// amountCents is signed: negative debits, positive credits. allowNegative is
// false for user spending and true for administrative corrections.
func (s *Store) Adjust(ctx context.Context, userID int64, kind string, amountCents int64, description string, meta map[string]any, idempotencyKey string, allowNegative bool) (Transaction, Wallet, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Transaction{}, Wallet{}, err
	}
	defer tx.Rollback()

	var w Wallet
	err = tx.QueryRowContext(ctx, `
		INSERT INTO wallets (user_id) VALUES ($1)
		ON CONFLICT (user_id) DO UPDATE SET updated_at = wallets.updated_at
		RETURNING id, user_id, balance_cents, currency`, userID).
		Scan(&w.ID, &w.UserID, &w.BalanceCents, &w.Currency)
	if err != nil {
		return Transaction{}, Wallet{}, err
	}
	// Re-read under a lock: the upsert above does not serialise concurrent
	// callers, and the balance we write must be the one we decided from.
	if err := tx.QueryRowContext(ctx, `SELECT balance_cents FROM wallets WHERE id = $1 FOR UPDATE`, w.ID).Scan(&w.BalanceCents); err != nil {
		return Transaction{}, Wallet{}, err
	}

	if idempotencyKey != "" {
		existing, err := scanTx(tx.QueryRowContext(ctx,
			`SELECT id, type, amount_cents, balance_after_cents, description, meta, created_at
			 FROM wallet_transactions WHERE idempotency_key = $1`, idempotencyKey))
		if err == nil {
			// Already applied. Return the original entry and the current balance
			// so a retry is indistinguishable from the first call.
			return existing, w, tx.Commit()
		}
		if !errors.Is(err, ErrNotFound) {
			return Transaction{}, Wallet{}, err
		}
	}

	newBalance := w.BalanceCents + amountCents
	if newBalance < 0 && !allowNegative {
		return Transaction{}, w, ErrInsufficientFunds
	}
	if _, err := tx.ExecContext(ctx, `UPDATE wallets SET balance_cents = $2, updated_at = now() WHERE id = $1`, w.ID, newBalance); err != nil {
		return Transaction{}, Wallet{}, err
	}

	if meta == nil {
		meta = map[string]any{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return Transaction{}, Wallet{}, err
	}
	var idemArg any
	if idempotencyKey != "" {
		idemArg = idempotencyKey
	}
	entry, err := scanTx(tx.QueryRowContext(ctx, `
		INSERT INTO wallet_transactions (wallet_id, type, amount_cents, balance_after_cents, description, meta, idempotency_key)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, type, amount_cents, balance_after_cents, description, meta, created_at`,
		w.ID, kind, amountCents, newBalance, description, metaJSON, idemArg))
	if err != nil {
		if isUnique(err) {
			return Transaction{}, Wallet{}, ErrDuplicate
		}
		return Transaction{}, Wallet{}, err
	}
	w.BalanceCents = newBalance
	return entry, w, tx.Commit()
}

func scanTx(row scanner) (Transaction, error) {
	var t Transaction
	var metaJSON []byte
	err := row.Scan(&t.ID, &t.Type, &t.AmountCents, &t.BalanceAfterCents, &t.Description, &metaJSON, &t.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Transaction{}, ErrNotFound
		}
		return Transaction{}, err
	}
	if len(metaJSON) > 0 {
		_ = json.Unmarshal(metaJSON, &t.Meta)
	}
	return t, nil
}

// Transactions returns the most recent ledger entries for a user.
func (s *Store) Transactions(ctx context.Context, userID int64, limit int) ([]Transaction, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT t.id, t.type, t.amount_cents, t.balance_after_cents, t.description, t.meta, t.created_at
		FROM wallet_transactions t JOIN wallets w ON w.id = t.wallet_id
		WHERE w.user_id = $1 ORDER BY t.id DESC LIMIT $2`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Transaction
	for rows.Next() {
		t, err := scanTx(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- signing keys

// SigningKey is a stored RSA private key in PEM form.
type SigningKey struct {
	KID        string
	PrivatePEM string
}

// ActiveSigningKeys returns every key still trusted for verification, newest
// first. The newest signs; the rest keep already-issued tokens valid across a
// rotation.
func (s *Store) ActiveSigningKeys(ctx context.Context) ([]SigningKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kid, private_pem FROM signing_keys WHERE is_active ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SigningKey
	for rows.Next() {
		var k SigningKey
		if err := rows.Scan(&k.KID, &k.PrivatePEM); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// InsertSigningKey stores a newly generated key. Concurrent boots race here; the
// primary key makes the loser's insert a no-op and both then read the winner.
func (s *Store) InsertSigningKey(ctx context.Context, k SigningKey) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO signing_keys (kid, private_pem) VALUES ($1, $2) ON CONFLICT (kid) DO NOTHING`, k.KID, k.PrivatePEM)
	return err
}

// Cleanup deletes expired codes, tokens and sessions.
func (s *Store) Cleanup(ctx context.Context) error {
	stmts := []string{
		`DELETE FROM oauth_codes WHERE expires_at < now() - interval '1 day'`,
		`DELETE FROM oauth_refresh_tokens WHERE expires_at < now() - interval '7 days'`,
		`DELETE FROM sessions WHERE expires_at < now()`,
		`DELETE FROM phone_codes WHERE expires_at < now() - interval '1 day'`,
		`DELETE FROM email_codes WHERE expires_at < now() - interval '1 day'`,
		`DELETE FROM telegram_login_codes WHERE expires_at < now()`,
		`DELETE FROM crm_outbox WHERE status = 'done' AND updated_at < now() - interval '30 days'`,
	}
	for _, q := range stmts {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// ListUsers returns every account, newest first. Small deployments only — the
// admin page shows the whole list rather than paging.
func (s *Store) ListUsers(ctx context.Context, limit int) ([]User, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+userColumns+` FROM users ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetActive enables or disables an account. A disabled account cannot sign in
// and its existing sessions stop resolving.
func (s *Store) SetActive(ctx context.Context, id int64, active bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET is_active = $2, updated_at = now() WHERE id = $1`, id, active)
	return err
}

// ------------------------------------------------------ NabuCRM intake outbox

// ReportSignups turns the NabuCRM signup report on or off. When on, every
// account CreateUser makes — except an administrator, who is staff rather than
// a customer — queues one report in the transaction that creates it. onError
// hears a report that could not be queued; the account is created regardless.
func (s *Store) ReportSignups(on bool, onError func(error)) {
	s.reportSignups = on
	s.onReportError = onError
}

const insertOutbox = `INSERT INTO crm_outbox (event_id, event, payload) VALUES ($1, $2, $3) ON CONFLICT (event_id) DO NOTHING`

// queueSignup writes the account's signup report inside the creating
// transaction, under a savepoint: in Postgres one failed statement aborts the
// whole transaction, and a broken outbox must not take sign-up down with it.
func (s *Store) queueSignup(ctx context.Context, tx *sql.Tx, u User) {
	if !s.reportSignups || u.IsAdmin {
		return
	}
	err := func() error {
		payload, err := json.Marshal(crmintake.Signup(u.ID, u.Name, u.Email, u.Phone, u.CreatedAt))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `SAVEPOINT crm_outbox`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, insertOutbox, crmintake.SignupEventID(u.ID), "signup", string(payload)); err != nil {
			if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT crm_outbox`); rbErr != nil {
				return errors.Join(err, rbErr)
			}
			return err
		}
		_, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT crm_outbox`)
		return err
	}()
	if err != nil && s.onReportError != nil {
		s.onReportError(err)
	}
}

// QueueSignupBackfill queues a signup report for every existing account that
// is not an administrator, dated to when the account was made. Safe to run
// again: event ids come from the account, so a second run queues nothing and
// an account the live hook already queued is skipped.
func (s *Store) QueueSignupBackfill(ctx context.Context) (queued, total int, err error) {
	var lastID int64
	for {
		rows, err := s.db.QueryContext(ctx,
			`SELECT `+userColumns+` FROM users WHERE is_admin = FALSE AND id > $1 ORDER BY id LIMIT 500`, lastID)
		if err != nil {
			return queued, total, err
		}
		var page []User
		for rows.Next() {
			u, err := scanUser(rows)
			if err != nil {
				rows.Close()
				return queued, total, err
			}
			page = append(page, u)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return queued, total, err
		}
		if len(page) == 0 {
			return queued, total, nil
		}
		for _, u := range page {
			payload, err := json.Marshal(crmintake.Signup(u.ID, u.Name, u.Email, u.Phone, u.CreatedAt))
			if err != nil {
				return queued, total, err
			}
			res, err := s.db.ExecContext(ctx, insertOutbox, crmintake.SignupEventID(u.ID), "signup", string(payload))
			if err != nil {
				return queued, total, err
			}
			if n, _ := res.RowsAffected(); n == 1 {
				queued++
			}
			total++
			lastID = u.ID
		}
	}
}

// ClaimCRMEvents hands out due reports, each pushed out of reach for lease so
// an overlapping pass or a second replica cannot send it twice. SKIP LOCKED
// lets replicas claim side by side without waiting on each other.
func (s *Store) ClaimCRMEvents(ctx context.Context, limit int, lease time.Duration) ([]crmintake.Row, error) {
	rows, err := s.db.QueryContext(ctx, `
		UPDATE crm_outbox SET next_attempt_at = now() + make_interval(secs => $2), updated_at = now()
		WHERE id IN (
			SELECT id FROM crm_outbox
			WHERE status = 'pending' AND next_attempt_at <= now()
			ORDER BY id LIMIT $1
			FOR UPDATE SKIP LOCKED)
		RETURNING id, event_id, payload, attempts`, limit, lease.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []crmintake.Row
	for rows.Next() {
		var r crmintake.Row
		var payload string
		if err := rows.Scan(&r.ID, &r.EventID, &payload, &r.Attempts); err != nil {
			return nil, err
		}
		r.Payload = []byte(payload)
		out = append(out, r)
	}
	return out, rows.Err()
}

// RetryCRMEvent records a failed attempt and when to try again.
func (s *Store) RetryCRMEvent(ctx context.Context, id int64, attempts int, next time.Time, lastErr string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE crm_outbox SET attempts = $2, next_attempt_at = $3, last_error = $4, updated_at = now() WHERE id = $1`,
		id, attempts, next, lastErr)
	return err
}

// FinishCRMEvent settles a report as done or failed.
func (s *Store) FinishCRMEvent(ctx context.Context, id int64, status string, attempts int, lastErr string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE crm_outbox SET status = $2, attempts = $3, last_error = $4, updated_at = now() WHERE id = $1`,
		id, status, attempts, lastErr)
	return err
}

// RequeueFailedCRMEvents puts every refused report back in the queue, for once
// the cause — usually a wrong NABUGATE_SECRET — has been fixed.
func (s *Store) RequeueFailedCRMEvents(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE crm_outbox SET status = 'pending', attempts = 0, next_attempt_at = now(), updated_at = now() WHERE status = 'failed'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
