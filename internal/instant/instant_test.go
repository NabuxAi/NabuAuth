package instant

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The addresses that do something on a GET are never loaded before the click,
// and the pages around them still are.
func TestAddressesThatDoSomethingOnAGetAreNeverLoadedEarly(t *testing.T) {
	never := []string{
		"/oauth/authorize", // mints a code and redirects to the app
		"/oauth/logout",    // ends the session
		"/login/google",    // starts a provider trip: state cookie
		"/login/google/callback",
		"/login/telegram",
		"/login/telegram/callback",
		"/login/telegram/complete",
		"/logout",
		"/oauth/token",
		"/oauth/userinfo",
		"/oauth/jwks.json",
		"/api/v1/user",
		"/api/v1/wallet/balance",
		"/.well-known/openid-configuration",
		"/mcp",
		"/healthz",
		"/static/app.css",
	}
	for _, path := range never {
		if !IsNever(path) {
			t.Errorf("%s does something on a GET (or is not a page) and must never be loaded before the click", path)
		}
	}

	pages := []string{"/", "/login", "/register", "/dashboard", "/admin/users", "/loginx", "/oauthx"}
	for _, path := range pages {
		if IsNever(path) {
			t.Errorf("%s is a page; leaving it off the early loads makes it slow for nothing", path)
		}
	}
}

func TestEveryWayABrowserSaysEarlyIsHeard(t *testing.T) {
	early := []map[string]string{
		{"Sec-Purpose": "prefetch"},
		{"Sec-Purpose": "prefetch;prerender"},
		{"Sec-Purpose": "prefetch;anonymous-client-ip"},
		{"Purpose": "prefetch"},
		{"X-Moz": "prefetch"},
		{"X-Purpose": "preview"},
	}
	for _, headers := range early {
		r := httptest.NewRequest(http.MethodGet, "/login", nil)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		if !IsSpeculative(r) {
			t.Errorf("%v is an early load", headers)
		}
	}
	if IsSpeculative(httptest.NewRequest(http.MethodGet, "/login", nil)) {
		t.Error("a request with no purpose is a click")
	}
}

// A prerendered page sends Sec-Purpose on everything it loads while hidden —
// its stylesheet, fonts, scripts, its own fetch() calls and their POSTs — and
// only its own navigation says Sec-Fetch-Dest: document. Refusing the rest
// would hand the click a broken page.
func TestOnlyThePageItselfIsRefusedNeverWhatItLoads(t *testing.T) {
	ran := false
	h := Refuse(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ran = true
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		method, target, dest string
		refused              bool
	}{
		{http.MethodGet, "/static/app.css", "style", false},
		{http.MethodGet, "/static/fonts/x.woff2", "font", false},
		{http.MethodGet, "/static/nabu.js", "script", false},
		{http.MethodGet, "/api/v1/user", "empty", false},
		{http.MethodPost, "/oauth/token", "empty", false},
		{http.MethodGet, "/static/app.css", "document", true},
		{http.MethodGet, "/static/app.css", "", true},
		{http.MethodGet, "/oauth/logout", "document", true},
		{http.MethodGet, "/oauth/logout", "iframe", true},
		{http.MethodGet, "/oauth/authorize?client_id=x", "frame", true},
		{http.MethodPost, "/logout", "document", true},
		{http.MethodGet, "/login", "document", false},
	}
	for _, c := range cases {
		ran = false
		r := httptest.NewRequest(c.method, c.target, nil)
		r.Header.Set("Sec-Purpose", "prefetch;prerender")
		if c.dest != "" {
			r.Header.Set("Sec-Fetch-Dest", c.dest)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if c.refused && (w.Code != http.StatusServiceUnavailable || ran) {
			t.Errorf("%s %s (dest %q) = %d, handler ran %v; the early load of a page there must be refused", c.method, c.target, c.dest, w.Code, ran)
		}
		if !c.refused && (w.Code != http.StatusOK || !ran) {
			t.Errorf("%s %s (dest %q) = %d; a prerendered page loading this must get it", c.method, c.target, c.dest, w.Code)
		}
	}
}

func TestRefusedBeforeTheHandlerRuns(t *testing.T) {
	ran := false
	h := Refuse(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ran = true
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		method, target, purpose string
		refused                 bool
	}{
		{http.MethodGet, "/oauth/logout", "prefetch", true},
		{http.MethodGet, "/oauth/authorize?client_id=x", "prefetch;prerender", true},
		{http.MethodGet, "/login/google?next=%2Fdashboard", "prefetch;prerender", true},
		// The query does the work here: the language cookie, Telegram's start.
		{http.MethodGet, "/login?lang=fa", "prefetch;prerender", true},
		{http.MethodGet, "/dashboard?lang=en", "prefetch", true},
		{http.MethodGet, "/login?via=telegram&next=%2Fdashboard", "prefetch;prerender", true},
		{http.MethodPost, "/login", "prefetch", true},
		// Pages are served to an early load.
		{http.MethodGet, "/login?next=%2Fdashboard", "prefetch;prerender", false},
		{http.MethodGet, "/register", "prefetch;prerender", false},
		{http.MethodGet, "/dashboard", "prefetch", false},
		{http.MethodHead, "/login", "prefetch", false},
		// The click itself is never refused.
		{http.MethodGet, "/oauth/logout", "", false},
		{http.MethodGet, "/login?lang=fa", "", false},
	}
	for _, c := range cases {
		ran = false
		r := httptest.NewRequest(c.method, c.target, nil)
		if c.purpose != "" {
			r.Header.Set("Sec-Purpose", c.purpose)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if c.refused {
			if w.Code != http.StatusServiceUnavailable || ran {
				t.Errorf("%s %s (%q): status %d, handler ran %v; want 503 before the handler", c.method, c.target, c.purpose, w.Code, ran)
			}
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("%s: Cache-Control %q, want no-store", c.target, got)
			}
			if got := w.Header().Get("Vary"); got != "Sec-Purpose" {
				t.Errorf("%s: Vary %q, want Sec-Purpose", c.target, got)
			}
			if len(w.Header().Values("Set-Cookie")) != 0 {
				t.Errorf("%s: a refusal set a cookie", c.target)
			}
		} else if w.Code != http.StatusOK || !ran {
			t.Errorf("%s %s (%q): status %d, handler ran %v; want it served", c.method, c.target, c.purpose, w.Code, ran)
		}
	}
}

func TestSignInPagesPrerenderOnAHoverAndAccountPagesPrefetchOnAPress(t *testing.T) {
	for _, c := range []struct {
		area, action, eagerness string
	}{
		{SignIn, "prerender", "moderate"},
		{Account, "prefetch", "conservative"},
	} {
		raw := string(Rules(c.area))
		if strings.Contains(raw, "</script") || strings.Contains(raw, "<") {
			t.Fatalf("%s: the rules are printed raw inside a <script>: %s", c.area, raw)
		}
		var rules map[string][]struct {
			Source    string `json:"source"`
			Eagerness string `json:"eagerness"`
			Where     struct {
				And []map[string]json.RawMessage `json:"and"`
			} `json:"where"`
		}
		if err := json.Unmarshal([]byte(raw), &rules); err != nil {
			t.Fatalf("%s: the rules are not JSON: %v\n%s", c.area, err, raw)
		}
		list := rules[c.action]
		if len(rules) != 1 || len(list) != 1 {
			t.Fatalf("%s: want one %s rule, got %s", c.area, c.action, raw)
		}
		if list[0].Source != "document" || list[0].Eagerness != c.eagerness {
			t.Errorf("%s: source %q eagerness %q, want document/%s", c.area, list[0].Source, list[0].Eagerness, c.eagerness)
		}
		and := list[0].Where.And
		if len(and) != 3 || string(and[0]["href_matches"]) != `"/*"` {
			t.Fatalf("%s: the first condition must be this host only: %s", c.area, raw)
		}

		var never struct {
			HrefMatches []string `json:"href_matches"`
		}
		if err := json.Unmarshal(and[1]["not"], &never); err != nil || strings.Join(never.HrefMatches, " ") != strings.Join(Never, " ") {
			t.Errorf("%s: the rules must leave out exactly Never, got %s", c.area, and[1]["not"])
		}
		var skipped struct {
			SelectorMatches []string `json:"selector_matches"`
		}
		if err := json.Unmarshal(and[2]["not"], &skipped); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"[data-no-prefetch]", `[href*="?lang="]`, `[href*="&lang="]`, `[href*="?via="]`, `[href*="&via="]`} {
			if !contains(skipped.SelectorMatches, want) {
				t.Errorf("%s: the rules do not skip %s", c.area, want)
			}
		}
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
