package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"nabuauth/internal/config"
	"nabuauth/internal/store"
	"nabuauth/internal/tokens"
)

type fakeTelegramTransport struct {
	mu   sync.Mutex
	sent []struct {
		ChatID int64  `json:"chat_id"`
		Text   string `json:"text"`
	}
}

func (f *fakeTelegramTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != "api.telegram.org" || !strings.HasSuffix(r.URL.Path, "/sendMessage") {
		return &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}
	var p struct {
		ChatID int64  `json:"chat_id"`
		Text   string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.sent = append(f.sent, p)
	f.mu.Unlock()
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true,"result":{}}`))}, nil
}
func (f *fakeTelegramTransport) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.sent) }
func (f *fakeTelegramTransport) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent[len(f.sent)-1].Text
}

func codeUpdate(t *testing.T, id, uid, chatID int64, kind, text string) telegramCodeUpdate {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"update_id": id, "message": map[string]any{
		"from": map[string]any{"id": uid, "first_name": "Test", "username": "test_user", "language_code": "en"},
		"chat": map[string]any{"id": chatID, "type": kind}, "date": time.Now().Unix(), "text": text,
	}})
	if err != nil {
		t.Fatal(err)
	}
	var u telegramCodeUpdate
	if err = json.Unmarshal(raw, &u); err != nil {
		t.Fatal(err)
	}
	return u
}
func codeTestClient() *http.Client {
	return &http.Client{Jar: &cookieJar{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func startCodeTest(t *testing.T) (string, *store.Store, *Server, *fakeTelegramTransport) {
	t.Helper()
	t.Setenv("TEST_TELEGRAM_BOT_TOKEN", testBotToken)
	transport := &fakeTelegramTransport{}
	var srv *Server
	ts, st := newTestServerWithSetup(t, func(s *Server) {
		srv = s
		s.telegramBot = &telegramCodeBot{token: testBotToken, client: &http.Client{Transport: transport}, username: "TestAuthBot"}
	}, func(c *config.Config) { c.Telegram.BotTokenEnv = "TEST_TELEGRAM_BOT_TOKEN" })
	return ts.URL, st, srv, transport
}
func openCodeFlow(t *testing.T, client *http.Client, base, next string) string {
	t.Helper()
	resp, err := client.Get(base + "/login/telegram?next=" + url.QueryEscape(next))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	page := readBody(t, resp)
	flow := extractInput(page, "flow")
	if resp.StatusCode != 200 || !validTelegramFlowToken(flow) || !strings.Contains(page, "https://t.me/TestAuthBot?start=nabu_"+flow) ||
		strings.Contains(page, `type="tel"`) || !strings.Contains(page, `name="code"`) {
		t.Fatal("Telegram code page missing browser-bound deep link or contains phone form")
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("sensitive page not protected")
	}
	return flow
}
func issueCodeTest(t *testing.T, srv *Server, transport *fakeTelegramTransport, id, uid int64, flow string) string {
	t.Helper()
	before := transport.count()
	srv.handleTelegramCodeUpdate(context.Background(), srv.telegramBot, codeUpdate(t, id, uid, uid, "private", "/start nabu_"+flow))
	if transport.count() != before+1 {
		t.Fatal("expected one private delivery")
	}
	match := regexp.MustCompile(`Your NabuAuth sign-in code: ([0-9]{6})`).FindStringSubmatch(transport.last())
	if len(match) != 2 {
		t.Fatal("no login code in synthetic delivery")
	}
	return match[1]
}
func submitCodeTest(t *testing.T, c *http.Client, base, flow, code string) *http.Response {
	t.Helper()
	r, err := c.PostForm(base+"/login/telegram/code/verify", url.Values{"flow": {flow}, "code": {code}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Body.Close() })
	return r
}
func TestTelegramBotCodeBrowserBindingAndReplay(t *testing.T) {
	base, st, srv, transport := startCodeTest(t)
	uid := int64(555001)
	u := seedUser(t, st, "linked@example.test", "test-password-123")
	if err := st.LinkTelegram(context.Background(), u.ID, uid, "test_user"); err != nil {
		t.Fatal(err)
	}
	srv.handleTelegramCodeUpdate(context.Background(), srv.telegramBot, codeUpdate(t, 1, uid, uid, "private", "/start"))
	if transport.count() != 1 || !strings.Contains(transport.last(), "Welcome to NabuAuth") {
		t.Fatal("plain start must return welcome")
	}
	next := "/oauth/authorize?client_id=testapp&state=original"
	browser := codeTestClient()
	flow := openCodeFlow(t, browser, base, next)
	srv.handleTelegramCodeUpdate(context.Background(), srv.telegramBot, codeUpdate(t, 2, uid, -100, "group", "/start nabu_"+flow))
	srv.handleTelegramCodeUpdate(context.Background(), srv.telegramBot, codeUpdate(t, 3, uid, uid+1, "private", "/start nabu_"+flow))
	if transport.count() != 1 {
		t.Fatal("non-private sender was processed")
	}
	code := issueCodeTest(t, srv, transport, 4, uid, flow)
	// A second Telegram account may not rebind the flow.
	srv.handleTelegramCodeUpdate(context.Background(), srv.telegramBot, codeUpdate(t, 5, uid+1, uid+1, "private", "/start nabu_"+flow))
	if strings.Contains(transport.last(), "Your NabuAuth sign-in code:") {
		t.Fatal("second Telegram sender received a replacement code")
	}
	if r := submitCodeTest(t, codeTestClient(), base, flow, code); r.StatusCode != 401 {
		t.Fatalf("other browser got %d", r.StatusCode)
	}
	wrong := "000000"
	if wrong == code {
		wrong = "999999"
	}
	if r := submitCodeTest(t, browser, base, flow, wrong); r.StatusCode != 401 {
		t.Fatal("wrong code accepted")
	}
	r := submitCodeTest(t, browser, base, flow, code)
	if r.StatusCode != 302 || r.Header.Get("Location") != next {
		t.Fatalf("OAuth return changed: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	if got := sessionUser(t, st, r); got.ID != u.ID {
		t.Fatal("Telegram code signed into another account")
	}
	if r := submitCodeTest(t, browser, base, flow, code); r.StatusCode != 401 {
		t.Fatal("code replay accepted")
	}
	r, err := codeTestClient().Get(base + "/login/telegram?method=official")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	loc, _ := url.Parse(r.Header.Get("Location"))
	if r.StatusCode != 302 || loc.Host != "oauth.telegram.org" {
		t.Fatal("official fallback lost")
	}
}
func TestTelegramBotCodeAttemptsExpiryAndDisabledUser(t *testing.T) {
	base, st, srv, transport := startCodeTest(t)
	browser := codeTestClient()
	uid := int64(555002)
	flow := openCodeFlow(t, browser, base, "/dashboard")
	code := issueCodeTest(t, srv, transport, 10, uid, flow)
	wrong := "000000"
	if code == wrong {
		wrong = "999999"
	}
	for i := 0; i < 5; i++ {
		if r := submitCodeTest(t, browser, base, flow, wrong); r.StatusCode != 401 {
			t.Fatal("wrong code accepted")
		}
	}
	if r := submitCodeTest(t, browser, base, flow, code); r.StatusCode != 401 {
		t.Fatal("exhausted code accepted")
	}
	flow = openCodeFlow(t, browser, base, "/dashboard")
	code = issueCodeTest(t, srv, transport, 11, uid, flow)
	if _, err := st.DB().ExecContext(context.Background(), "UPDATE telegram_login_codes SET code_expires_at=now()-interval '1 second' WHERE flow_hash=$1", tokens.HashOpaque(flow)); err != nil {
		t.Fatal(err)
	}
	if r := submitCodeTest(t, browser, base, flow, code); r.StatusCode != 401 {
		t.Fatal("expired code accepted")
	}
	u := seedUser(t, st, "disabled@example.test", "test-password-123")
	if err := st.LinkTelegram(context.Background(), u.ID, uid, "test_user"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetActive(context.Background(), u.ID, false); err != nil {
		t.Fatal(err)
	}
	flow = openCodeFlow(t, browser, base, "/dashboard")
	code = issueCodeTest(t, srv, transport, 12, uid, flow)
	if r := submitCodeTest(t, browser, base, flow, code); r.StatusCode != 403 {
		t.Fatalf("disabled account returned %d", r.StatusCode)
	}
}
func TestTelegramBotCodeAtomicConsumption(t *testing.T) {
	_, st, _, _ := startCodeTest(t)
	ctx := context.Background()
	if err := st.CreateTelegramLogin(ctx, "synthetic-flow", "synthetic-browser", "/dashboard", "en", false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.IssueTelegramLoginCode(ctx, "synthetic-flow", "synthetic-digest", 123, 1, "Test", "", ""); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := st.ConsumeTelegramLoginCode(ctx, "synthetic-flow", "synthetic-browser", "synthetic-digest")
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly one successful redemption, got %d", successes)
	}
}
func TestSafeTelegramNext(t *testing.T) {
	for _, v := range []string{"https://example.test", "//example.test", "/\\example.test", "/%2fexample.test", "/%5cexample.test", "/%0aexample.test"} {
		if safeTelegramNext(v) != "" {
			t.Errorf("unsafe continuation accepted: %q", v)
		}
	}
	v := "/oauth/authorize?client_id=testapp&redirect_uri=https%3A%2F%2Fapp.test%2Fcallback"
	if safeTelegramNext(v) != v {
		t.Fatal("valid app state changed")
	}
}
