// Package instant makes the pages open the moment they are clicked, without
// turning them into a single-page app. Two things the browser does by itself:
//
//   - Speculation Rules: while the pointer rests on a link (or a finger presses
//     it), the browser loads the next page in the background, so the click
//     shows a page that is already there.
//   - Cross-document View Transitions: the old page crossfades into the new
//     one instead of blanking between them.
//
// Both are hints. A browser that knows neither navigates exactly as before;
// nothing here is needed for a page to work.
//
// An early load is a GET nobody has clicked, and on an identity server a GET
// can do a great deal: /oauth/authorize mints a code and hands it to an app,
// /oauth/logout ends the session, /login/google starts a trip whose state a
// second start replaces. So this package is the one place that says what the
// browser may load early and what it never may — the browser reads Never in
// the rules every page head draws (web/templates/layout.html), and Refuse
// reads the same list on the server, so a link the rules miss is still not
// followed.
package instant

import (
	"encoding/json"
	"html/template"
	"net/http"
	"regexp"
	"strings"
)

// The two kinds of page, which differ in how eagerly the next one is loaded.
const (
	// SignIn is the sign-in screens: sign in, create an account, approve an
	// app, the Telegram and error pages. They are public and their handlers
	// only read, so the next page is rendered in full after the pointer rests
	// on a link for a moment (or a finger lands on it) and the click swaps in
	// a finished page.
	SignIn = "sign-in"

	// Account is the signed-in pages: the dashboard and the admin screens. A
	// link there is fetched once it is pressed — the click is already under
	// way — and not on a hover. The dashboard does things when it opens: it
	// creates the wallet on the first look and reads (and clears) the
	// one-time "your account is new" note; and every page here is a request
	// that carries the session. A pointer crossing the app grid on its way to
	// "Sign out" should not send one for each tile it passes.
	Account = "account"
)

// Never is the addresses no page may load early, written as URL patterns: `*`
// is any run of characters, slashes included, and the query string is ignored
// (NeverQuery covers what a query does). The browser reads them in the rules,
// and IsNever matches them the same way on the server.
var Never = []string{
	// Every GET under /login/ starts or finishes a sign-in with a provider —
	// Google, Microsoft, Telegram: the start sets the state cookie that the
	// provider's answer must match (a second start replaces the first), and
	// the callback signs the browser in.
	"/login/*",
	// /oauth/authorize signs a visitor into an app: with a session and an
	// approved (or first-party) app it saves the grant, mints a code and
	// redirects to the app with it; with prompt=login ("Not you?") it ends the
	// session. /oauth/logout ends the session. The rest of /oauth/ is the
	// token, userinfo and key endpoints, which are not pages.
	"/oauth/*",
	// Signing out is a POST today; a GET here must never become one.
	"/logout", "/logout/*",
	// Machine endpoints, not pages.
	"/api/*", "/.well-known/*", "/mcp", "/mcp/*", "/healthz",
	// Files, not pages.
	"/static/*",
}

// NeverQuery is the query parameters that make a GET do something, on any
// address. The browser's rules cannot see a query (href_matches ignores it),
// so the links that carry one are left out by selector (Skip), and Refuse
// checks the parameter itself.
var NeverQuery = []string{
	// ?lang= writes the language cookie (server.rememberLang): a pointer
	// resting on "English" in the footer would switch the language before
	// anybody chose it.
	"lang",
	// /login?via=telegram starts Telegram's own sign-in where the gateway has
	// no Telegram route: a nonce cookie and a trip to oauth.telegram.org, or a
	// bot-code row in the database.
	"via",
}

// skip is the links the rules leave alone, whatever their address. A link
// that opens elsewhere, downloads, or that a script takes over (an onclick) is
// not a navigation to this page. data-no-prefetch is the way out for a link,
// or for everything inside an element that carries it. The Telegram popup
// button, which telegram-popup.js takes over, points at /login/telegram and is
// already on Never.
var skip = []string{
	"[data-no-prefetch]", "[data-no-prefetch] *",
	"[download]", `[target]:not([target="_self"])`, `[rel~="nofollow"]`,
	`[href^="#"]`,
	"[onclick]",
}

// Skip is skip plus a selector for every NeverQuery parameter, so the list of
// parameters is written once.
func Skip() []string {
	out := append([]string(nil), skip...)
	for _, key := range NeverQuery {
		out = append(out, `[href*="?`+key+`="]`, `[href*="&`+key+`="]`)
	}
	return out
}

type where struct {
	And []any `json:"and"`
}

type rule struct {
	Source    string `json:"source"`
	Where     where  `json:"where"`
	Eagerness string `json:"eagerness"`
}

// Rules is the JSON a <script type="speculationrules"> holds for a page of
// this kind.
//
// template.HTML, not template.JS: html/template does not treat a script whose
// type is "speculationrules" as JavaScript, so it would HTML-escape a
// template.JS value inside it — every quote turned into &#34; — and the browser
// would drop the rules as invalid JSON. json.Marshal already writes <, > and &
// as \u003c, \u003e and \u0026, so a "</script>" can never close the block.
func Rules(area string) template.HTML {
	w := where{And: []any{
		// A relative pattern resolves against the page itself: this host
		// only. An app on another host is not this page's to load.
		map[string]any{"href_matches": "/*"},
		map[string]any{"not": map[string]any{"href_matches": Never}},
		map[string]any{"not": map[string]any{"selector_matches": Skip()}},
	}}
	var rules map[string][]rule
	if area == Account {
		rules = map[string][]rule{"prefetch": {{Source: "document", Where: w, Eagerness: "conservative"}}}
	} else {
		rules = map[string][]rule{"prerender": {{Source: "document", Where: w, Eagerness: "moderate"}}}
	}
	out, err := json.Marshal(rules)
	if err != nil {
		// Built from constants above; it cannot fail at run time.
		panic(err)
	}
	return template.HTML(out)
}

// IsSpeculative reports whether nobody has clicked yet: the browser is loading
// this page in case they do. Chrome says so in Sec-Purpose ("prefetch", or
// "prefetch;prerender" when it renders the page too); older browsers in
// Purpose or X-Moz, Safari's link previews in X-Purpose. Such a request is
// never a visit or a choice — take nothing on it.
func IsSpeculative(r *http.Request) bool {
	for _, header := range []string{"Sec-Purpose", "Purpose", "X-Moz", "X-Purpose"} {
		value := strings.ToLower(strings.TrimSpace(r.Header.Get(header)))
		if strings.HasPrefix(value, "prefetch") || strings.HasPrefix(value, "prerender") || strings.HasPrefix(value, "preview") {
			return true
		}
	}
	return false
}

var neverPatterns = compile(Never)

func compile(patterns []string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, regexp.MustCompile("^"+strings.ReplaceAll(regexp.QuoteMeta(p), `\*`, ".*")+"$"))
	}
	return out
}

// IsNever reports whether a path is on Never — the same patterns the browser
// reads, matched the way it matches them.
func IsNever(path string) bool {
	for _, re := range neverPatterns {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

// IsNavigation reports whether this request loads a page — a document or a
// frame — rather than something a page loads. A request without
// Sec-Fetch-Dest comes from a browser too old to say, and counts as a page:
// that is the side a refusal can afford to err on.
func IsNavigation(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))) {
	case "", "document", "iframe", "frame":
		return true
	}
	return false
}

// Refuses reports whether this early load has to wait for the click.
//
// Only the page itself is refused, never what it loads. A prerendered sign-in
// page sends "Sec-Purpose: prefetch;prerender" on every request it makes while
// hidden — /static/app.css, its fonts and scripts, any fetch() — and only its
// own navigation says Sec-Fetch-Dest: document. Refusing those would hand the
// click a page without its stylesheet.
func Refuses(r *http.Request) bool {
	if !IsSpeculative(r) || !IsNavigation(r) {
		return false
	}
	// A page is loaded early with a GET. A navigation that claims to be early
	// and posts is not one the rules made.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return true
	}
	if IsNever(r.URL.Path) {
		return true
	}
	query := r.URL.Query()
	for _, key := range NeverQuery {
		if query.Has(key) {
			return true
		}
	}
	return false
}

// Refuse is the server's half: the early load of a page on Never (or of one
// carrying a NeverQuery parameter) is answered before anything else runs — no
// session is read, no cookie written, no row touched — and the click makes the
// real request. It guards against the links the rules did not foresee,
// another browser's prefetch, and the rules an old cached page still carries.
//
// 503, not a 2xx: the browser drops a failed early load, while a prefetched
// 204 would be used for the navigation, and a 204 navigation goes nowhere.
// no-store and Vary so no cache hands the refusal to the click.
func Refuse(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if Refuses(r) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Vary", "Sec-Purpose")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}
