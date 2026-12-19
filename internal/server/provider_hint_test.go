package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"nabuauth/internal/config"
)

// An app that shows its own "Continue with Google" or "Continue with Telegram"
// button names the provider on /oauth/authorize. A visitor who pressed it has
// already chosen, so they go straight to that provider instead of meeting our
// sign-in page and choosing a second time.

func TestAProviderHintSkipsTheSignInPageForGoogle(t *testing.T) {
	t.Setenv("TEST_SECRET_GOOGLE", "test-google-secret")
	ts, _ := newTestServer(t, func(cfg *config.Config) {
		cfg.LoginMethods = []config.Provider{googleProvider()}
	})

	loc := authorizeLocation(t, noFollowClient(), ts.URL, authorizeQuery(url.Values{"provider": {"google"}}))

	if loc.Path != "/login/google" {
		t.Fatalf("provider=google went to %s, want /login/google", loc)
	}
	assertNextIsTheAuthorizeRequestWithoutTheHint(t, loc)
}

func TestAProviderHintSkipsTheSignInPageForTelegram(t *testing.T) {
	ts, _, newClient := telegramServer(t)

	loc := authorizeLocation(t, newClient(), ts.URL, authorizeQuery(url.Values{"provider": {"Telegram"}}))

	if loc.Path != "/login/telegram" {
		t.Fatalf("provider=Telegram went to %s, want /login/telegram", loc)
	}
	assertNextIsTheAuthorizeRequestWithoutTheHint(t, loc)
}

// Where the gateway can hand a code to Telegram, an app's own "Continue with
// Telegram" button lands on the number form, bot token or not — never on
// Telegram's login page.
func TestAProviderHintForTelegramOpensTheNumberFormWhereTheGatewayHasTheRoute(t *testing.T) {
	t.Setenv("TEST_SMS_KEY", "test-sms-key")
	gw := newFakeGateway(t)
	for name, start := range map[string]func(t *testing.T) (string, *http.Client){
		"route only": func(t *testing.T) (string, *http.Client) {
			ts, _ := newTestServer(t, withTelegramRoute(gw))
			return ts.URL, noFollowClient()
		},
		"route and bot": func(t *testing.T) (string, *http.Client) {
			ts, _, newClient := telegramServer(t, withTelegramRoute(gw))
			return ts.URL, newClient()
		},
	} {
		t.Run(name, func(t *testing.T) {
			base, client := start(t)

			loc := authorizeLocation(t, client, base, authorizeQuery(url.Values{"provider": {"telegram"}}))
			if loc.Path != "/login" || loc.Query().Get("via") != "telegram" {
				t.Fatalf("provider=telegram went to %s, want /login?via=telegram", loc)
			}
			assertNextIsTheAuthorizeRequestWithoutTheHint(t, loc)

			// An old link straight to /login/telegram lands on the same form.
			resp, err := client.Get(base + "/login/telegram?next=" + url.QueryEscape("/dashboard"))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			old, _ := resp.Location()
			if resp.StatusCode != http.StatusFound || old == nil || old.Path != "/login" ||
				old.Query().Get("via") != "telegram" || old.Query().Get("next") != "/dashboard" {
				t.Fatalf("/login/telegram answered %d, location %v; want the number form", resp.StatusCode, old)
			}
		})
	}
	if gw.count() != 0 {
		t.Fatal("following the hint sent a code before a number was typed")
	}
}

func TestAProviderHintThisDeploymentCannotCompleteFallsBackToTheSignInPage(t *testing.T) {
	cases := map[string]func(*config.Config){
		// Listed in the file, secret nowhere: the trip would fail at the end.
		"google": func(cfg *config.Config) { cfg.LoginMethods = []config.Provider{googleProvider()} },
		// No bot token.
		"telegram": func(*config.Config) {},
		// Nobody has heard of it.
		"myspace": func(*config.Config) {},
		// Not a path segment.
		"../admin/users": func(*config.Config) {},
	}
	for hint, tweak := range cases {
		t.Run(hint, func(t *testing.T) {
			ts, _ := newTestServer(t, tweak)

			loc := authorizeLocation(t, noFollowClient(), ts.URL, authorizeQuery(url.Values{"provider": {hint}}))

			if loc.Path != "/login" {
				t.Fatalf("provider=%q went to %s, want the sign-in page", hint, loc)
			}
			assertNextIsTheAuthorizeRequestWithoutTheHint(t, loc)
		})
	}
}

func TestAProviderHintDoesNotSignOutAVisitorWhoIsAlreadyIn(t *testing.T) {
	t.Setenv("TEST_SECRET_GOOGLE", "test-google-secret")
	ts, st := newTestServer(t, func(cfg *config.Config) {
		cfg.LoginMethods = []config.Provider{googleProvider()}
	})
	seedUser(t, st, "user@nabuxai.com", "correct-horse-battery")
	client := signIn(t, ts, "user@nabuxai.com", "correct-horse-battery")

	resp, err := client.Get(ts.URL + "/oauth/authorize?" + authorizeQuery(url.Values{"provider": {"google"}}).Encode())
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	body := readBody(t, resp)

	// Signed in already: the approval page or straight back to the app, never
	// a sign-in — the hint is for choosing how to sign in, not for signing in
	// again.
	if loc, err := resp.Location(); err == nil && strings.HasPrefix(loc.Path, "/login") {
		t.Fatalf("a signed-in visitor was sent to %s", loc)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize answered %d: %s", resp.StatusCode, truncate(body))
	}
}

func TestPromptNoneStillWinsOverAProviderHint(t *testing.T) {
	t.Setenv("TEST_SECRET_GOOGLE", "test-google-secret")
	ts, _ := newTestServer(t, func(cfg *config.Config) {
		cfg.LoginMethods = []config.Provider{googleProvider()}
	})

	loc := authorizeLocation(t, noFollowClient(), ts.URL, authorizeQuery(url.Values{"provider": {"google"}, "prompt": {"none"}}))

	if got := loc.Scheme + "://" + loc.Host + loc.Path; got != "http://app.test/callback" {
		t.Fatalf("prompt=none with a provider hint went to %s, want the app's callback", loc)
	}
	if loc.Query().Get("error") != "login_required" {
		t.Errorf("error = %q, want login_required", loc.Query().Get("error"))
	}
}

// The way back is the same authorize request, minus the hint: a provider that
// fails returns the visitor to the full sign-in page, not into the same trip.
func assertNextIsTheAuthorizeRequestWithoutTheHint(t *testing.T, loc *url.URL) {
	t.Helper()
	next, err := url.Parse(loc.Query().Get("next"))
	if err != nil || next.Path != "/oauth/authorize" {
		t.Fatalf("next = %q, want the authorize request", loc.Query().Get("next"))
	}
	if next.Query().Has("provider") {
		t.Errorf("next still carries the provider hint: %s", next)
	}
	if next.Query().Get("state") != "st-42" || next.Query().Get("client_id") != "testapp" {
		t.Errorf("next lost the app's request: %s", next)
	}
}
