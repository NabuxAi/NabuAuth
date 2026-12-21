-- NabuAuth schema. Applied on every boot; every statement is idempotent so a
-- redeploy against an existing database is a no-op rather than a failure.

CREATE TABLE IF NOT EXISTS users (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT        NOT NULL,
    email          TEXT        NOT NULL UNIQUE,
    phone          TEXT        UNIQUE,
    password_hash  TEXT        NOT NULL,
    avatar_url     TEXT,
    is_active      BOOLEAN     NOT NULL DEFAULT TRUE,
    is_admin       BOOLEAN     NOT NULL DEFAULT FALSE,
    email_verified_at TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A phone that proved itself is a way in, so the account has to record that the
-- proof happened rather than trusting whatever string sits in the phone column.
ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_verified_at TIMESTAMPTZ;

-- An account whose only identifier is a verified phone number has no email, and
-- inventing one would be a fabricated address that email_verified:false would
-- then be lying about. Dropping a NOT NULL that is already dropped is a no-op,
-- so this is safe on every boot.
ALTER TABLE users ALTER COLUMN email DROP NOT NULL;

-- A username is the third thing somebody may type at the door. Plenty of people
-- know the handle they picked and not which of their addresses the account was
-- made with, and the door asks for one identifier without saying which kind it
-- has to be. Nullable, because almost no account has one, and unique without
-- regard to case, because "Hussein" and "hussein" being two accounts is a way to
-- impersonate somebody.
ALTER TABLE users ADD COLUMN IF NOT EXISTS username TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_key ON users (lower(username));

-- When the account's owner last chose (or was shown) its password. NULL means
-- nobody knows it: the phone, email-code and provider doors store a random hash
-- the person has never seen. Changing a password asks for the current one
-- unless this is NULL, so without the column a passwordless account could never
-- get a password at all. Added with a default so every account that existed
-- before this column reads as having a known password — the cautious answer,
-- since that keeps asking them for it — then the default is dropped so new
-- rows say what their door actually did. Both statements are no-ops on later
-- boots.
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_set_at TIMESTAMPTZ DEFAULT now();
ALTER TABLE users ALTER COLUMN password_set_at DROP DEFAULT;

-- A Telegram account that signs in to this one. Telegram gives no email or
-- phone number, so its numeric id is the only thing to recognise it by; unique,
-- so one Telegram account opens exactly one Nabu account. The username is kept
-- only to show which Telegram account is connected; it can change, the id
-- cannot.
ALTER TABLE users ADD COLUMN IF NOT EXISTS telegram_id BIGINT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS telegram_username TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS users_telegram_id_key ON users (telegram_id);

-- One-time codes for phone sign-in. Keyed by the number rather than by a user:
-- the code is asked for before anyone knows whether an account exists, and this
-- table must not become the place to ask. Only the hash is stored, for the same
-- reason authorization codes are hashed — a database dump must not be enough to
-- redeem a code that is still inside its window. The primary key on phone means
-- a resend replaces the live code instead of leaving several valid at once.
CREATE TABLE IF NOT EXISTS phone_codes (
    phone      TEXT PRIMARY KEY,
    code_hash  TEXT        NOT NULL,
    attempts   INT         NOT NULL DEFAULT 0,
    sent_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

-- One-time codes for email sign-in, on exactly the terms phone codes get: keyed
-- by the address and never by a user, hashed at rest, and replaced — not
-- accumulated — on a resend.
CREATE TABLE IF NOT EXISTS email_codes (
    email      TEXT PRIMARY KEY,
    code_hash  TEXT        NOT NULL,
    attempts   INT         NOT NULL DEFAULT 0,
    sent_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

-- Registered ecosystem apps. Rows are upserted from apps.yaml on boot, so the
-- config file — not a dashboard click — is the source of truth for who may sign
-- users in.
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id       TEXT PRIMARY KEY,
    name            TEXT        NOT NULL,
    description     TEXT        NOT NULL DEFAULT '',
    icon            TEXT        NOT NULL DEFAULT '',
    app_url         TEXT        NOT NULL DEFAULT '',
    badge           TEXT        NOT NULL DEFAULT '',
    secret_hash     TEXT        NOT NULL DEFAULT '',
    redirect_uris   TEXT        NOT NULL DEFAULT '',
    scopes          TEXT        NOT NULL DEFAULT '',
    is_confidential BOOLEAN     NOT NULL DEFAULT TRUE,
    is_listed       BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Authorization codes. Only the hash is stored: a database dump must not be
-- enough to redeem a code that is still inside its 10-minute window.
CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash        TEXT PRIMARY KEY,
    client_id        TEXT        NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    user_id          BIGINT      NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri     TEXT        NOT NULL,
    scopes           TEXT        NOT NULL DEFAULT '',
    code_challenge   TEXT        NOT NULL DEFAULT '',
    challenge_method TEXT        NOT NULL DEFAULT '',
    nonce            TEXT        NOT NULL DEFAULT '',
    expires_at       TIMESTAMPTZ NOT NULL,
    consumed_at      TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    client_id  TEXT        NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    user_id    BIGINT      NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scopes     TEXT        NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_user_idx ON oauth_refresh_tokens (user_id);

-- Every token minted from one login shares a family: the root token's hash.
-- Rotation carries it forward, so presenting an already-rotated token is proof
-- that two parties hold tokens from the same login and lets us revoke all of
-- them. Nullable because rows issued before this column existed have no family;
-- those fall back to revoking the user's tokens for that client.
ALTER TABLE oauth_refresh_tokens ADD COLUMN IF NOT EXISTS family_id TEXT;

CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_family_idx ON oauth_refresh_tokens (family_id);

-- Browser sessions for the NabuAuth login screen itself. Separate from OAuth
-- tokens: this cookie proves "the user is signed in here", nothing more.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    BIGINT      NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Remembered consent, so an already-approved app does not re-prompt on every
-- redirect through /oauth/authorize.
CREATE TABLE IF NOT EXISTS oauth_consents (
    user_id    BIGINT      NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id  TEXT        NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    scopes     TEXT        NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, client_id)
);

CREATE TABLE IF NOT EXISTS wallets (
    id            BIGSERIAL PRIMARY KEY,
    user_id       BIGINT      NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    balance_cents BIGINT      NOT NULL DEFAULT 0,
    currency      TEXT        NOT NULL DEFAULT 'OMR',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- amount_cents is signed: a debit is negative, a top-up positive, so the ledger
-- sums to the balance and a wrong sign shows up as a reconciliation error
-- instead of silently crediting a spend.
CREATE TABLE IF NOT EXISTS wallet_transactions (
    id                  BIGSERIAL PRIMARY KEY,
    wallet_id           BIGINT      NOT NULL REFERENCES wallets(id) ON DELETE CASCADE,
    type                TEXT        NOT NULL,
    amount_cents        BIGINT      NOT NULL,
    balance_after_cents BIGINT      NOT NULL,
    description         TEXT        NOT NULL DEFAULT '',
    meta                JSONB       NOT NULL DEFAULT '{}'::jsonb,
    idempotency_key     TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS wallet_transactions_wallet_idx ON wallet_transactions (wallet_id, id DESC);

-- Retrying a debit must not charge twice. The metering caller (NabuGate) sends a
-- stable key per request; the unique index turns a duplicate into a lookup.
CREATE UNIQUE INDEX IF NOT EXISTS wallet_transactions_idem_idx
    ON wallet_transactions (idempotency_key) WHERE idempotency_key IS NOT NULL;

-- The token signing key lives in the database rather than in an env var so a
-- fresh deploy signs valid tokens with no manual key ceremony, and every replica
-- signs with the same key.
CREATE TABLE IF NOT EXISTS signing_keys (
    kid         TEXT PRIMARY KEY,
    private_pem TEXT        NOT NULL,
    is_active   BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Reports of new accounts on their way to NabuCRM's intake door
-- (internal/crmintake, NabuCRM docs/crm-intake.md). Written in the transaction
-- that creates the account and drained by a background sender, so NabuCRM
-- being down delays a report instead of losing it or failing the sign-in.
-- event_id is derived from the account, so the live hook and the backfill can
-- never queue the same account twice. payload is TEXT, not JSONB: it is signed
-- byte for byte, and JSONB would reorder it.
CREATE TABLE IF NOT EXISTS crm_outbox (
    id              BIGSERIAL PRIMARY KEY,
    event_id        TEXT        NOT NULL UNIQUE,
    event           TEXT        NOT NULL,
    payload         TEXT        NOT NULL,
    status          TEXT        NOT NULL DEFAULT 'pending',
    attempts        INTEGER     NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error      TEXT        NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS crm_outbox_due_idx ON crm_outbox (next_attempt_at) WHERE status = 'pending';

-- Private Telegram-bot sign-in, independent of phone delivery and the signed
-- provider callback. Only digests are stored; all challenges expire quickly.
CREATE TABLE IF NOT EXISTS telegram_login_codes (
    flow_hash TEXT PRIMARY KEY,
    browser_hash TEXT NOT NULL,
    next_path TEXT NOT NULL DEFAULT '',
    lang TEXT NOT NULL DEFAULT 'en',
    popup BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ NOT NULL,
    telegram_id BIGINT,
    first_name TEXT NOT NULL DEFAULT '',
    last_name TEXT NOT NULL DEFAULT '',
    telegram_username TEXT NOT NULL DEFAULT '',
    code_hash TEXT NOT NULL DEFAULT '',
    code_expires_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0,
    sends INTEGER NOT NULL DEFAULT 0,
    last_sent_at TIMESTAMPTZ,
    last_update_id BIGINT NOT NULL DEFAULT -1
);
CREATE INDEX IF NOT EXISTS telegram_login_codes_expiry ON telegram_login_codes (expires_at);

-- Store only a digest of revoked access tokens, never the bearer itself.
CREATE TABLE IF NOT EXISTS oauth_revoked_access_tokens (
    token_hash TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS oauth_revoked_access_expiry_idx ON oauth_revoked_access_tokens(expires_at);
