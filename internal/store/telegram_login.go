package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"time"
)

// TelegramLogin contains a browser-bound, short-lived sign-in flow. Telegram
// identity is assigned exclusively from a private Bot API update, never from
// the browser's submitted fields.
type TelegramLogin struct {
	Next, Lang                    string
	Popup                         bool
	TelegramID                    int64
	FirstName, LastName, Username string
}

func (s *Store) CreateTelegramLogin(ctx context.Context, flowHash, browserHash, next, lang string, popup bool) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO telegram_login_codes
        (flow_hash, browser_hash, next_path, lang, popup, expires_at)
        VALUES ($1,$2,$3,$4,$5,now()+interval '10 minutes')`,
		flowHash, browserHash, next, lang, popup)
	return err
}

// IssueTelegramLoginCode binds the first Telegram sender to the challenge.
// A second sender cannot replace it; repeated delivery is bounded and an
// already handled update cannot rotate a valid code on replay.
func (s *Store) IssueTelegramLoginCode(ctx context.Context, flowHash, codeHash string,
	telegramID, updateID int64, firstName, lastName, username string) (string, error) {
	var lang string
	err := s.db.QueryRowContext(ctx, `UPDATE telegram_login_codes SET
        telegram_id=$2, code_hash=$3, first_name=$4, last_name=$5, telegram_username=$6,
        sends=sends+1, last_sent_at=now(), last_update_id=$7,
        code_expires_at=LEAST(expires_at,now()+interval '5 minutes')
        WHERE flow_hash=$1 AND expires_at>now() AND attempts<5 AND sends<3
        AND (telegram_id IS NULL OR telegram_id=$2)
        AND (last_sent_at IS NULL OR last_sent_at<now()-interval '30 seconds')
        AND last_update_id<$7
        RETURNING lang`, flowHash, telegramID, codeHash, firstName, lastName, username, updateID).Scan(&lang)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return lang, err
}

// TelegramLoginPage returns only the non-identity state to the browser that
// initiated this flow. It never exposes the account before proof of possession.
func (s *Store) TelegramLoginPage(ctx context.Context, flowHash, browserHash string) (TelegramLogin, error) {
	var f TelegramLogin
	err := s.db.QueryRowContext(ctx, `SELECT next_path,lang,popup FROM telegram_login_codes
        WHERE flow_hash=$1 AND browser_hash=$2 AND expires_at>now() AND attempts<5`, flowHash, browserHash).Scan(&f.Next, &f.Lang, &f.Popup)
	if errors.Is(err, sql.ErrNoRows) {
		return TelegramLogin{}, ErrNotFound
	}
	return f, err
}

// ConsumeTelegramLoginCode serializes concurrent guesses and consumes the
// challenge exactly once, before any user/session lookup. The digest is keyed
// by the server's bot credential so a database-only leak cannot guess codes.
func (s *Store) ConsumeTelegramLoginCode(ctx context.Context, flowHash, browserHash, codeHash string) (TelegramLogin, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TelegramLogin{}, err
	}
	defer tx.Rollback()
	var f TelegramLogin
	var stored string
	var attempts int
	var expires time.Time
	err = tx.QueryRowContext(ctx, `SELECT next_path,lang,popup,COALESCE(telegram_id,0),
        first_name,last_name,telegram_username,code_hash,attempts,
        COALESCE(code_expires_at,expires_at)
        FROM telegram_login_codes
        WHERE flow_hash=$1 AND browser_hash=$2 AND expires_at>now()
        FOR UPDATE`, flowHash, browserHash).Scan(&f.Next, &f.Lang, &f.Popup, &f.TelegramID,
		&f.FirstName, &f.LastName, &f.Username, &stored, &attempts, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return TelegramLogin{}, ErrNotFound
	}
	if err != nil {
		return TelegramLogin{}, err
	}
	if f.TelegramID <= 0 || stored == "" || attempts >= 5 || !time.Now().Before(expires) {
		return TelegramLogin{}, ErrNotFound
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(codeHash)) != 1 {
		if _, err = tx.ExecContext(ctx, `UPDATE telegram_login_codes SET attempts=attempts+1 WHERE flow_hash=$1`, flowHash); err != nil {
			return TelegramLogin{}, err
		}
		if err = tx.Commit(); err != nil {
			return TelegramLogin{}, err
		}
		return TelegramLogin{}, ErrNotFound
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM telegram_login_codes WHERE flow_hash=$1`, flowHash); err != nil {
		return TelegramLogin{}, err
	}
	if err = tx.Commit(); err != nil {
		return TelegramLogin{}, err
	}
	return f, nil
}
