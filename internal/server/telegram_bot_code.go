package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"nabuauth/internal/i18n"
	"nabuauth/internal/store"
	"nabuauth/internal/tokens"
)

const telegramCodeCookie = "nabuauth_tg_code"
const telegramCodeTTL = 10 * time.Minute

var telegramUsernamePattern = regexp.MustCompile("^[A-Za-z0-9_]{5,32}$")
var telegramCodePattern = regexp.MustCompile("^[0-9]{6}$")
var errTelegramBotConflict = errors.New("Telegram bot already has an update consumer")
var errTelegramBotUnauthorized = errors.New("Telegram bot credentials rejected")

type telegramCodeBot struct {
	token    string
	client   *http.Client
	mu       sync.RWMutex
	username string
}

func (b *telegramCodeBot) readyUsername() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.username
}

func (b *telegramCodeBot) setReady(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.username = name
}

// Never return Telegram response bodies or transport errors: they can contain
// private message contents or the bot token embedded in the request URL.
func (b *telegramCodeBot) call(ctx context.Context, method string, body any, result any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return errors.New("Telegram request encoding failed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bot"+b.token+"/"+method, bytes.NewReader(raw))
	if err != nil {
		return errors.New("Telegram request invalid")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return errors.New("Telegram API unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		return errTelegramBotConflict
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return errTelegramBotUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Telegram API returned HTTP %d", resp.StatusCode)
	}
	var envelope struct {
		OK        bool            `json:"ok"`
		Result    json.RawMessage `json:"result"`
		ErrorCode int             `json:"error_code"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&envelope) != nil {
		return errors.New("Telegram API returned invalid JSON")
	}
	if !envelope.OK {
		if envelope.ErrorCode == 409 {
			return errTelegramBotConflict
		}
		if envelope.ErrorCode == 401 {
			return errTelegramBotUnauthorized
		}
		return errors.New("Telegram API rejected request")
	}
	if result != nil && json.Unmarshal(envelope.Result, result) != nil {
		return errors.New("Telegram API returned invalid result")
	}
	return nil
}

type telegramCodeUser struct {
	ID           int64  `json:"id"`
	IsBot        bool   `json:"is_bot"`
	FirstName    string `json:"first_name"`
	LastName     string `json:"last_name"`
	Username     string `json:"username"`
	LanguageCode string `json:"language_code"`
}
type telegramCodeUpdate struct {
	ID      int64 `json:"update_id"`
	Message *struct {
		From *telegramCodeUser `json:"from"`
		Date int64             `json:"date"`
		Text string            `json:"text"`
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
	} `json:"message"`
}

// StartTelegramBotCodes is opt-in, called before the HTTP listener starts.
// Existing webhooks are not replaced. A conflicting consumer stops this
// worker instead of attempting to take control of the bot.
func (s *Server) StartTelegramBotCodes(ctx context.Context) {
	if s.telegramBot != nil || s.cfg.Telegram.OIDCConfigured() || s.cfg.Telegram.BotID()=="" {
		return
	}
	b := &telegramCodeBot{token: s.cfg.Telegram.BotToken(), client: &http.Client{
		Timeout:       28 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	s.telegramBot = b
	go s.runTelegramCodeBot(ctx, b)
}

func (s *Server) runTelegramCodeBot(ctx context.Context, b *telegramCodeBot) {
	id, err := strconv.ParseInt(s.cfg.Telegram.BotID(), 10, 64)
	if err != nil || id <= 0 {
		return
	}
	lockID := int64(621534372198123) + id
	for ctx.Err() == nil {
		conn, err := s.store.DB().Conn(ctx)
		if err == nil {
			var locked bool
			err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", lockID).Scan(&locked)
			if err == nil && locked {
				stop := s.pollTelegramCodeBot(ctx, b, conn, id)
				b.setReady("")
				c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_, unlockErr := conn.ExecContext(c, "SELECT pg_advisory_unlock($1)", lockID)
				cancel()
				if unlockErr != nil {
					_ = conn.Raw(func(any) error { return driver.ErrBadConn })
				}
				_ = conn.Close()
				if stop {
					return
				}
			} else {
				_ = conn.Close()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (s *Server) pollTelegramCodeBot(ctx context.Context, b *telegramCodeBot, conn *sql.Conn, id int64) bool {
	var me telegramCodeUser
	if err := b.call(ctx, "getMe", map[string]any{}, &me); err != nil {
		s.log.Warn("Telegram code bot identity unavailable")
		return errors.Is(err, errTelegramBotUnauthorized)
	}
	if !me.IsBot || me.ID != id || !telegramUsernamePattern.MatchString(me.Username) {
		s.log.Warn("Telegram code bot identity mismatch")
		return true
	}
	var webhook struct {
		URL string `json:"url"`
	}
	if err := b.call(ctx, "getWebhookInfo", map[string]any{}, &webhook); err != nil {
		return errors.Is(err, errTelegramBotUnauthorized)
	}
	if webhook.URL != "" {
		s.log.Warn("Telegram code bot not started: existing webhook")
		return true
	}
	var offset int64
	timeout := 0
	for ctx.Err() == nil {
		if conn.PingContext(ctx) != nil {
			return false
		}
		var updates []telegramCodeUpdate
		err := b.call(ctx, "getUpdates", map[string]any{
			"offset": offset, "timeout": timeout, "limit": 20, "allowed_updates": []string{"message"},
		}, &updates)
		if err != nil {
			b.setReady("")
			if errors.Is(err, errTelegramBotConflict) || errors.Is(err, errTelegramBotUnauthorized) {
				s.log.Warn("Telegram code bot stopped: conflicting consumer or invalid credentials")
				return true
			}
			s.log.Warn("Telegram code bot temporarily unavailable")
			select {
			case <-ctx.Done():
				return true
			case <-time.After(3 * time.Second):
			}
			continue
		}
		if b.readyUsername() == "" {
			b.setReady(me.Username)
			s.log.Info("Telegram code bot ready", "username", me.Username)
		}
		timeout = 20
		for _, u := range updates {
			if u.ID < offset || u.ID <= 0 || u.ID == int64(^uint64(0)>>1) {
				continue
			}
			s.handleTelegramCodeUpdate(ctx, b, u)
			// Code issuance is atomically deduplicated by the update ID.
			// If delivery is ambiguous the same code cannot be reissued on
			// replay; the user can explicitly request a new flow.
			offset = u.ID + 1
		}
	}
	return true
}

// take is an atomic bounded budget for anonymous challenge creation and
// Telegram delivery. It does not evict live lockouts to make room for abuse.
func (t *throttle) take(key string, limit int, window time.Duration) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if len(t.attempts) >= 20000 {
		for k, v := range t.attempts {
			if !now.Before(v.until) {
				delete(t.attempts, k)
			}
		}
		if len(t.attempts) >= 20000 && t.attempts[key] == nil {
			return false
		}
	}
	a := t.attempts[key]
	if a == nil || !now.Before(a.until) {
		a = &attempt{until: now.Add(window)}
		t.attempts[key] = a
	}
	if a.count >= limit {
		return false
	}
	a.count++
	return true
}

func validTelegramFlowToken(v string) bool {
	if len(v) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(v)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == v
}
func telegramCodeDigest(token, flowHash, code string) string {
	key := sha256.Sum256([]byte("nabuauth:telegram-bot-code:" + token))
	m := hmac.New(sha256.New, key[:])
	_, _ = m.Write([]byte(flowHash + "\x00" + code))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
func limitTelegramProfile(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func (s *Server) handleTelegramCodeUpdate(ctx context.Context, b *telegramCodeBot, u telegramCodeUpdate) {
	m := u.Message
	if m == nil || m.From == nil || m.From.IsBot || m.From.ID <= 0 ||
		m.Chat.Type != "private" || m.Chat.ID != m.From.ID || u.ID <= 0 {
		return
	}
	age := time.Since(time.Unix(m.Date, 0))
	if age > telegramCodeTTL || age < -time.Minute {
		return
	}
	fields := strings.Fields(m.Text)
	if len(fields) == 0 || len(fields) > 2 {
		return
	}
	cmd := strings.ToLower(fields[0])
	name := strings.ToLower(b.readyUsername())
	start := cmd == "/start" || (name != "" && cmd == "/start@"+name)
	help := cmd == "/help" || (name != "" && cmd == "/help@"+name)
	if !start && !help {
		return
	}
	uid := strconv.FormatInt(m.From.ID, 10)
	if !s.throttle.take("tg-code-user:"+uid, 8, 10*time.Minute) ||
		!s.throttle.take("tg-code-bot-global", 1000, 10*time.Minute) {
		return
	}
	lang := strings.ToLower(strings.SplitN(m.From.LanguageCode, "-", 2)[0])
	if !i18n.Supported(lang) {
		lang = "en"
	}
	loginURL := strings.TrimRight(s.cfg.Server.Issuer, "/") + "/login/telegram"
	send := func(text string) {
		if err := b.call(ctx, "sendMessage", map[string]any{
			"chat_id": m.From.ID, "text": text,
			"link_preview_options": map[string]bool{"is_disabled": true},
		}, nil); err != nil {
			s.log.Warn("Telegram code delivery not confirmed")
		}
	}
	if len(fields) == 1 {
		send(i18n.T(lang, "Welcome to NabuAuth. Open the sign-in page, choose Telegram and press Start from the link to receive your one-time code.") + "\n\n" + loginURL)
		return
	}
	if !start || !strings.HasPrefix(fields[1], "nabu_") {
		return
	}
	flow := strings.TrimPrefix(fields[1], "nabu_")
	if !validTelegramFlowToken(flow) {
		return
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return
	}
	code := fmt.Sprintf("%06d", n.Int64())
	hash := tokens.HashOpaque(flow)
	preferred, err := s.store.IssueTelegramLoginCode(ctx, hash, telegramCodeDigest(b.token, hash, code), m.From.ID, u.ID,
		limitTelegramProfile(m.From.FirstName, 100), limitTelegramProfile(m.From.LastName, 100), limitTelegramProfile(m.From.Username, 64))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			send(i18n.T(lang, "This login request has expired or is already in use. Open a new request on the NabuAuth sign-in page.") + "\n\n" + loginURL)
		} else {
			s.log.Warn("Telegram code issuance failed")
		}
		return
	}
	if i18n.Supported(preferred) {
		lang = preferred
	}
	send(i18n.T(lang, "Your NabuAuth sign-in code: %s", code) + "\n\n" +
		i18n.T(lang, "Enter this code only in the NabuAuth page you opened. It expires within five minutes. Never share it with anyone or any bot."))
}

// Only a local continuation, never a URL that browsers normalize to another
// origin (including encoded slashes/backslashes and control characters).
func safeTelegramNext(next string) string {
	if safeNext(next) == "" {
		return ""
	}
	u, err := url.Parse(next)
	if err != nil || u.IsAbs() || u.Host != "" || u.Opaque != "" || !strings.HasPrefix(u.Path, "/") ||
		strings.HasPrefix(u.Path, "//") || strings.Contains(u.Path, "\\") {
		return ""
	}
	for _, r := range u.Path {
		if unicode.IsControl(r) {
			return ""
		}
	}
	return next
}
func (s *Server) telegramCodeBrowser(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: telegramCodeCookie, Value: value, Path: "/login/telegram",
		MaxAge: maxAge, HttpOnly: true, Secure: s.cfg.Server.UseSecureCookies(), SameSite: http.SameSiteLaxMode})
}
func (s *Server) startTelegramBotCode(w http.ResponseWriter, r *http.Request, flow telegramFlow) {
	name := s.telegramBot.readyUsername()
	if name == "" {
		s.leaveForTelegram(w, r, flow)
		return
	}
	if !s.throttle.take("tg-code-start:"+clientIP(r), 10, 10*time.Minute) ||
		!s.throttle.take("tg-code-start-global", 1500, 10*time.Minute) {
		s.renderLogin(w, r, http.StatusTooManyRequests, flow.Next, "", "Too many wrong attempts. Try again in a few minutes.")
		return
	}
	raw, hash, err := tokens.NewOpaque()
	if err != nil {
		s.renderLogin(w, r, http.StatusInternalServerError, flow.Next, "", "Could not start that sign-in. Try again.")
		return
	}
	browser, browserHash, err := tokens.NewOpaque()
	if err != nil {
		s.renderLogin(w, r, http.StatusInternalServerError, flow.Next, "", "Could not start that sign-in. Try again.")
		return
	}
	lang := i18n.Pick(r).Code
	if err = s.store.CreateTelegramLogin(r.Context(), hash, browserHash, flow.Next, lang, flow.Popup); err != nil {
		s.log.Error("Telegram code flow creation failed")
		s.renderLogin(w, r, http.StatusInternalServerError, flow.Next, "", "Could not start that sign-in. Try again.")
		return
	}
	s.telegramCodeBrowser(w, browser, int(telegramCodeTTL.Seconds()))
	s.renderTelegramCodePage(w, r, http.StatusOK, raw, name, store.TelegramLogin{Next: flow.Next, Lang: lang, Popup: flow.Popup}, "")
}
func (s *Server) renderTelegramCodePage(w http.ResponseWriter, r *http.Request, status int, flow, name string, f store.TelegramLogin, msg string) {
	q := url.Values{"method": {"official"}}
	if f.Next != "" {
		q.Set("next", f.Next)
	}
	if f.Popup {
		q.Set("popup", "1")
	}
	restart := url.Values{}
	if f.Next != "" {
		restart.Set("next", f.Next)
	}
	if f.Popup {
		restart.Set("popup", "1")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex")
	s.render(w, r, status, "telegram_code.html", map[string]any{
		"Title": "Sign in with Telegram", "Flow": flow, "BotLink": "https://t.me/" + name + "?start=nabu_" + flow,
		"Next": f.Next, "App": s.connectingApp(r, f.Next), "Error": msg,
		"OfficialLink": "/login/telegram?" + q.Encode(), "RestartLink": "/login/telegram?" + restart.Encode(),
	})
}
func (s *Server) handleTelegramBotCodeVerify(w http.ResponseWriter, r *http.Request) {
 if s.cfg.Telegram.OIDCConfigured(){http.Error(w,"Legacy Telegram login disabled",http.StatusGone);return}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !s.cfg.Telegram.Configured() {
		s.telegramUnavailable(w, r)
		return
	}
	if !s.throttle.take("tg-code-verify:"+clientIP(r), 30, 10*time.Minute) {
		s.renderLogin(w, r, http.StatusTooManyRequests, "", "", "Too many wrong attempts. Try again in a few minutes.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.ParseForm() != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	flow := r.PostFormValue("flow")
	browser, err := r.Cookie(telegramCodeCookie)
	if err != nil || !validTelegramFlowToken(flow) || !validTelegramFlowToken(browser.Value) {
		s.renderLogin(w, r, http.StatusUnauthorized, "", "", "That sign-in has expired. Please try again.")
		return
	}
	hash, bhash := tokens.HashOpaque(flow), tokens.HashOpaque(browser.Value)
	f, err := s.store.TelegramLoginPage(r.Context(), hash, bhash)
	if err != nil {
		s.renderLogin(w, r, http.StatusUnauthorized, "", "", "That sign-in has expired. Please try again.")
		return
	}
	code := strings.TrimSpace(r.PostFormValue("code"))
	if telegramCodePattern.MatchString(code) {
		var verified store.TelegramLogin
		verified, err = s.store.ConsumeTelegramLoginCode(r.Context(), hash, bhash, telegramCodeDigest(s.cfg.Telegram.BotToken(), hash, code))
		if err == nil {
			s.telegramCodeBrowser(w, "", -1)
			s.finishTelegramSignIn(w, r, telegramProfile{ID: verified.TelegramID, FirstName: verified.FirstName, LastName: verified.LastName, Username: verified.Username},
				telegramFlow{Mode: "signin", Next: safeTelegramNext(verified.Next), Popup: verified.Popup})
			return
		}
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("Telegram code verification failed")
		}
	}
	name := ""
	if s.telegramBot != nil {
		name = s.telegramBot.readyUsername()
	}
	if _, err = s.store.TelegramLoginPage(r.Context(), hash, bhash); err == nil && name != "" {
		s.renderTelegramCodePage(w, r, http.StatusUnauthorized, flow, name, f, "That code is wrong or has expired.")
		return
	}
	s.renderLogin(w, r, http.StatusUnauthorized, f.Next, "", "That sign-in has expired. Please try again.")
}
