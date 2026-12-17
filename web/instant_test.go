package web

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var speculationRules = regexp.MustCompile(`(?s)<script type="speculationrules">(.*?)</script>`)

// Every page document asks the browser to load the next page before the click
// and to crossfade into it (internal/instant). A transition runs only when
// both pages ask for it, so one document that forgets makes every move to or
// from it blink. This renders every page template and reads its head: a new
// page that builds its own document instead of using "head" or "auth-head"
// fails here.
func TestEveryPageHeadAsksForInstantPages(t *testing.T) {
	templates, err := Templates()
	if err != nil {
		t.Fatal(err)
	}
	// Enough for the head and most of each page; a page that needs more stops
	// with an error after its head, which is all this reads.
	data := map[string]any{
		"Lang": "en", "Dir": "ltr", "Title": "A page", "Issuer": "https://auth.nabuxai.com",
		"LangLinks": []map[string]any{{"Code": "fa", "Name": "فارسی", "URL": "/login?lang=fa"}},
	}

	// The account pages load the next one on a press, the sign-in screens on
	// a hover; see instant.Account and instant.SignIn.
	wantAction := map[string]string{"dashboard.html": "prefetch", "admin_users.html": "prefetch"}

	documents := []string{}
	for _, tmpl := range templates.Templates() {
		name := tmpl.Name()
		if !strings.HasSuffix(name, ".html") {
			continue
		}
		var out bytes.Buffer
		execErr := templates.ExecuteTemplate(&out, name, data)
		page := out.String()
		if !strings.Contains(page, "<html") {
			continue // a partial, not a document
		}
		documents = append(documents, name)

		head, _, closed := strings.Cut(page, "</head>")
		if !closed {
			t.Errorf("%s: could not render its head: %v", name, execErr)
			continue
		}
		if !strings.Contains(head, "<style data-instant-pages>") || !strings.Contains(head, "@view-transition{navigation:auto}") {
			t.Errorf("%s: its head has no crossfade, so moving to or from it blinks", name)
		}
		if !strings.Contains(head, "prefers-reduced-motion: no-preference") {
			t.Errorf("%s: the crossfade is not for a reader who asked for less motion", name)
		}
		found := speculationRules.FindAllStringSubmatch(head, -1)
		if len(found) != 1 {
			t.Errorf("%s: its head draws %d speculation rules, want 1", name, len(found))
			continue
		}
		// Printed as JSON, not as a quoted (or HTML-escaped) string: a browser
		// drops rules it cannot parse without a word.
		var rules map[string]any
		if err := json.Unmarshal([]byte(found[0][1]), &rules); err != nil {
			t.Errorf("%s: the speculation rules are not valid JSON (%v): %s", name, err, found[0][1])
			continue
		}
		want := wantAction[name]
		if want == "" {
			want = "prerender"
		}
		if _, ok := rules[want]; !ok || len(rules) != 1 {
			t.Errorf("%s: want a %s rule, got %s", name, want, found[0][1])
		}
	}

	sort.Strings(documents)
	if len(documents) < 9 {
		t.Fatalf("found only %d page documents (%v); the walk is looking in the wrong place", len(documents), documents)
	}
}

// The footer's language links write the language cookie, so the rules must
// leave them out; their markup is what the selectors match.
func TestTheLanguageLinksAreNotLoadedEarly(t *testing.T) {
	templates, err := Templates()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := templates.ExecuteTemplate(&out, "login.html", map[string]any{
		"Lang": "en", "Dir": "ltr", "Kind": "",
		"LangLinks": []map[string]any{{"Code": "fa", "Name": "فارسی", "URL": "/login?lang=fa"}},
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `href="/login?lang=fa"`) {
		t.Fatal(`the language link no longer carries ?lang= in its href, which is what the rules' [href*="?lang="] matches`)
	}
	rules := speculationRules.FindStringSubmatch(out.String())
	if len(rules) < 2 || !strings.Contains(rules[1], `[href*=\"?lang=\"]`) {
		t.Fatalf("the sign-in page's rules do not leave out the language links: %v", rules)
	}
}
