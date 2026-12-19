package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"nabuauth/internal/config"
	"nabuauth/internal/tokens"
)

// Every page asks the browser to load the next page before the click
// (internal/instant). An early load is a GET nobody has clicked, and here a
// GET can sign a visitor into an app, sign them out, or start a sign-in. These
// hold that none of those happens before the click, and that pages are still
// served to an early load.

// earlyGet makes the request Chrome makes while the pointer rests on a link:
// the page's own navigation, marked as early.
func earlyGet(t *testing.T, client *http.Client, target, purpose string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Purpose", purpose)
	req.Header.Set("Sec-Fetch-Dest", "document")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("early load of %s: %v", target, err)
	}
	return resp
}

func assertRefused(t *testing.T, resp *http.Response, what string) {
	t.Helper()
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("an early load of %s answered %d, want 503: %s", what, resp.StatusCode, truncate(string(body)))
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("%s: Cache-Control %q, want no-store", what, got)
	}
	if got := resp.Header.Get("Vary"); got != "Sec-Purpose" {
		t.Errorf("%s: Vary %q, want Sec-Purpose", what, got)
	}
	if cookies := resp.Header.Values("Set-Cookie"); len(cookies) != 0 {
		t.Errorf("%s: the refusal wrote cookies %v", what, cookies)
	}
}

// The refusal comes before the session is read or a cookie written. The
// server here has no database: anything that got past the refusal and reached
// for the session would panic into a 500.
func TestAnEarlyLoadIsRefusedBeforeTheSessionIsRead(t *testing.T) {
	kid, pem, err := tokens.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := tokens.NewKeyring([]struct{ KID, PEM string }{{kid, pem}})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(&config.Config{
		Server: config.Server{Issuer: "http://nabuauth.test"},
		Scopes: config.DefaultScopes,
	}, nil, keys, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	for _, target := range []string{
		"/oauth/logout",
		"/oauth/authorize?client_id=testapp&response_type=code&redirect_uri=http%3A%2F%2Fapp.test%2Fcallback",
		"/login/google?next=%2Fdashboard",
		"/login/telegram",
		"/login?lang=fa",
		"/login?via=telegram",
		"/api/v1/user",
	} {
		for _, purpose := range []string{"prefetch", "prefetch;prerender"} {
			req := httptest.NewRequest(http.MethodGet, target, nil)
			req.Header.Set("Sec-Purpose", purpose)
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: "a-session"})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			assertRefused(t, rec.Result(), target+" ("+purpose+")")
		}
	}
}

// A prerendered sign-in page loads its stylesheet, fonts and scripts while
// hidden, each with the same Sec-Purpose as the page. They are served — /static
// is on Never only as a page — or the click would show the page unstyled.
func TestAPrerenderedPageGetsItsStylesheetAndScripts(t *testing.T) {
	kid, pem, err := tokens.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := tokens.NewKeyring([]struct{ KID, PEM string }{{kid, pem}})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(&config.Config{
		Server: config.Server{Issuer: "http://nabuauth.test"},
		Scopes: config.DefaultScopes,
	}, nil, keys, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	for _, c := range []struct{ target, dest string }{
		{"/static/app.css", "style"},
		{"/static/nabu.js", "script"},
		{"/static/telegram-popup.js", "script"},
		{"/oauth/jwks.json", "empty"},
	} {
		req := httptest.NewRequest(http.MethodGet, c.target, nil)
		req.Header.Set("Sec-Purpose", "prefetch;prerender")
		req.Header.Set("Sec-Fetch-Dest", c.dest)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("a prerendered page's %s request for %s = %d, want it served", c.dest, c.target, rec.Code)
		}
	}

	// The same address loaded early as a page is still refused.
	req := httptest.NewRequest(http.MethodGet, "/static/app.css", nil)
	req.Header.Set("Sec-Purpose", "prefetch;prerender")
	req.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assertRefused(t, rec.Result(), "/static/app.css as a page")
}

func TestAnEarlyLoadOfSignOutLeavesTheVisitorSignedIn(t *testing.T) {
	ts, st := newTestServer(t)
	seedUser(t, st, "user@nabuxai.com", "correct-horse-battery")
	client := signIn(t, ts, "user@nabuxai.com", "correct-horse-battery")

	assertRefused(t, earlyGet(t, client, ts.URL+"/oauth/logout", "prefetch"), "/oauth/logout")
	assertRefused(t, earlyGet(t, client, ts.URL+"/oauth/logout", "prefetch;prerender"), "/oauth/logout")

	resp, err := client.Get(ts.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("after an early load of sign-out the dashboard answered %d: the visitor was signed out by a hover", resp.StatusCode)
	}

	// The click still signs out.
	resp, err = client.Get(ts.URL + "/oauth/logout")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = client.Get(ts.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "/login") {
		t.Fatalf("the click on sign-out did not sign out: dashboard answered %d", resp.StatusCode)
	}
}

// /oauth/authorize, for a signed-in visitor and a first-party app, records the
// grant, mints a code and sends the browser to the app with it. None of that
// may happen on a hover.
func TestAnEarlyLoadOfAuthorizeMintsNoCode(t *testing.T) {
	ts, st := newTestServer(t, withFirstPartyApp)
	seedUser(t, st, "user@nabuxai.com", "correct-horse-battery")
	client := signIn(t, ts, "user@nabuxai.com", "correct-horse-battery")
	target := ts.URL + "/oauth/authorize?" + firstPartyQuery(nil).Encode()

	assertRefused(t, earlyGet(t, client, target, "prefetch;prerender"), "/oauth/authorize")
	// "Not you?" is the same address with prompt=login, which ends the session.
	assertRefused(t, earlyGet(t, client, ts.URL+"/oauth/authorize?"+firstPartyQuery(url.Values{"prompt": {"login"}}).Encode(), "prefetch"), "/oauth/authorize?prompt=login")

	for table, what := range map[string]string{"oauth_codes": "code", "oauth_consents": "grant"} {
		var n int
		if err := st.DB().QueryRowContext(context.Background(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("an early load of authorize left %d %s rows", n, what)
		}
	}

	// The click signs in as before.
	loc := authorizeLocation(t, client, ts.URL, firstPartyQuery(nil))
	if loc.Host != "fp.test" || loc.Query().Get("code") == "" {
		t.Fatalf("the click on authorize got %s, want a code", loc)
	}
}

func TestAnEarlyLoadOfAProviderStartLeavesNoState(t *testing.T) {
	t.Setenv("TEST_PROVIDER_SECRET", "provider-secret")
	idp := fakeProvider(t, map[string]any{"email": "someone@nabuxai.com", "email_verified": true})
	ts, _ := newTestServer(t, withProvider(idp))

	assertRefused(t, earlyGet(t, noFollowClient(), ts.URL+"/login/stub?next=%2Fdashboard", "prefetch;prerender"), "/login/stub")
	assertRefused(t, earlyGet(t, noFollowClient(), ts.URL+"/login/stub/callback?code=x&state=y", "prefetch"), "/login/stub/callback")

	// The click starts the trip.
	if _, state := startProviderSignIn(t, ts, "/dashboard"); state == "" {
		t.Fatal("the click on the provider button did not start a sign-in")
	}
}

func TestAnEarlyLoadOfALanguageLinkSwitchesNothing(t *testing.T) {
	ts, _ := newTestServer(t)

	assertRefused(t, earlyGet(t, noFollowClient(), ts.URL+"/login?lang=fa", "prefetch;prerender"), "/login?lang=fa")

	resp, err := noFollowClient().Get(ts.URL + "/login?lang=fa")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), "\n"), "lang=fa") {
		t.Fatal("the click on a language no longer remembers it")
	}
}

func TestPagesAreServedToAnEarlyLoad(t *testing.T) {
	ts, st := newTestServer(t)
	seedAdmin(t, st, "admin@nabuxai.com", "correct-horse-battery")
	client := signIn(t, ts, "admin@nabuxai.com", "correct-horse-battery")

	for path, action := range map[string]string{
		"/login":       `{"prerender":`,
		"/register":    `{"prerender":`,
		"/dashboard":   `{"prefetch":`,
		"/admin/users": `{"prefetch":`,
	} {
		for _, purpose := range []string{"prefetch", "prefetch;prerender"} {
			resp := earlyGet(t, client, ts.URL+path, purpose)
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("an early load of %s (%s) answered %d; a page must be served", path, purpose, resp.StatusCode)
				continue
			}
			if !strings.Contains(string(body), `<script type="speculationrules">`+action) {
				t.Errorf("%s does not carry its %s rules", path, action)
			}
		}
	}
}

// The sign-in page and the dashboard each show a note once — "you have signed
// out", "your account is ready" — and clear it. A page loaded before the click
// may never be shown, so it must neither show the note nor use it up.
func TestAnEarlyLoadDoesNotUseUpTheOneTimeNotes(t *testing.T) {
	ts, st := newTestServer(t)
	seedUser(t, st, "user@nabuxai.com", "correct-horse-battery")
	client := signIn(t, ts, "user@nabuxai.com", "correct-horse-battery")

	for _, c := range []struct {
		path, cookie, note string
	}{
		{"/dashboard", welcomeCookie, "Your Nabu account is ready."},
		{"/login", signedOutCookie, "You have signed out of Nabu on this browser."},
	} {
		get := func(purpose string) (string, []string) {
			req, _ := http.NewRequest(http.MethodGet, ts.URL+c.path, nil)
			if purpose != "" {
				req.Header.Set("Sec-Purpose", purpose)
			}
			req.AddCookie(&http.Cookie{Name: c.cookie, Value: "1"})
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return string(body), resp.Header.Values("Set-Cookie")
		}

		page, cookies := get("prefetch;prerender")
		if strings.Contains(page, c.note) || strings.Contains(strings.Join(cookies, "\n"), c.cookie) {
			t.Errorf("an early load of %s showed or used up its one-time note", c.path)
		}
		page, cookies = get("")
		if !strings.Contains(page, c.note) || !strings.Contains(strings.Join(cookies, "\n"), c.cookie+"=;") {
			t.Errorf("the click on %s no longer shows and clears its one-time note", c.path)
		}
	}
}
