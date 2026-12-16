package web

import (
	"bytes"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestWithoutTheGatewayRouteTelegramOpensItsLoginPage(t *testing.T) {
	templates, err := Templates()
	if err != nil {
		t.Fatal(err)
	}
	data := map[string]any{
		"Lang": "en", "Dir": "ltr", "Title": "Sign in", "Kind": "",
		"Issuer": "https://auth.nabuxai.com", "Telegram": true,
		"TelegramCode": true, "Sms": true, "Next": "/oauth/authorize?client_id=testapp&redirect_uri=https%3A%2F%2Fexample.test%2Fcb&state=a-b",
	}
	var out bytes.Buffer
	if err := templates.ExecuteTemplate(&out, "login.html", data); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	if strings.Contains(page, `href="/login?via=telegram`) || strings.Contains(page, `type="tel" name="identifier"`) {
		t.Fatal("without the gateway route the Telegram button must not ask for a number")
	}
	for _, wanted := range []string{"data-telegram-popup", "/static/telegram-popup.js", "data-telegram-code", "name=\"via\" value=\"telegram\""} {
		if !strings.Contains(page, wanted) {
			t.Errorf("login page missing %q", wanted)
		}
	}
	popupHref := regexp.MustCompile(`data-telegram-popup href="([^"]+)"`).FindStringSubmatch(page)
	if len(popupHref) < 2 {
		t.Fatal("Telegram popup link not rendered")
	}
	parsed, err := url.Parse(html.UnescapeString(popupHref[1]))
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.Query().Get("next"); got != data["Next"].(string) {
		t.Errorf("OAuth next state changed: got %q, want %q", got, data["Next"])
	}

	var complete bytes.Buffer
	if err := templates.ExecuteTemplate(&complete, "telegram_complete.html", map[string]any{
		"Lang": "en", "Dir": "ltr", "Title": "Completed", "Next": "/dashboard",
	}); err != nil {
		t.Fatal(err)
	}
	for _, wanted := range []string{"telegram-complete.js", "id=\"telegram-complete-continue\""} {
		if !strings.Contains(complete.String(), wanted) {
			t.Errorf("completion page missing %q", wanted)
		}
	}
}

func TestTelegramIsANumberAndACodeWhereTheGatewayRouteExists(t *testing.T) {
	templates, err := Templates()
	if err != nil {
		t.Fatal(err)
	}
	next := "/oauth/authorize?client_id=testapp&redirect_uri=https%3A%2F%2Fexample.test%2Fcb&state=a-b"
	data := map[string]any{
		"Lang": "en", "Dir": "ltr", "Title": "Sign in", "Kind": "",
		"Issuer": "https://auth.nabuxai.com", "Telegram": true,
		"TelegramPhone": true, "TelegramCode": true, "Sms": true, "Next": next,
	}
	var out bytes.Buffer
	if err := templates.ExecuteTemplate(&out, "login.html", data); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	if strings.Contains(page, "data-telegram-popup") {
		t.Fatal("the Telegram button still opens Telegram's login page")
	}
	button := regexp.MustCompile(`class="provider provider-telegram" href="([^"]+)"`).FindStringSubmatch(page)
	if len(button) < 2 {
		t.Fatalf("Telegram button not rendered:\n%s", page)
	}
	parsed, err := url.Parse(html.UnescapeString(button[1]))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Path != "/login" || parsed.Query().Get("via") != "telegram" || parsed.Query().Get("next") != next {
		t.Errorf("Telegram button goes to %q, want /login?via=telegram carrying next", parsed)
	}

	// The page the button opens: a number, and the code goes to Telegram.
	data["Via"] = "telegram"
	out.Reset()
	if err := templates.ExecuteTemplate(&out, "login.html", data); err != nil {
		t.Fatal(err)
	}
	form := out.String()
	for _, wanted := range []string{`type="tel"`, `name="via" value="telegram"`, "Send the code to Telegram", "Sign in with Telegram"} {
		if !strings.Contains(form, wanted) {
			t.Errorf("Telegram number form missing %q", wanted)
		}
	}
	if strings.Contains(form, "provider-telegram") {
		t.Error("the Telegram number form shows the Telegram button again")
	}
}

func TestTelegramCodeIsOnlyOfferedWhenGatewayEnabled(t *testing.T) {
	templates, err := Templates()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := templates.ExecuteTemplate(&out, "login.html", map[string]any{
		"Lang": "en", "Dir": "ltr", "Telegram": true, "TelegramCode": false, "Sms": false,
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "data-telegram-code") {
		t.Fatal("Telegram code option shown without messaging gateway")
	}
}

// Nabu keeps both sign-in pages company: the art is loaded, the fields carry his
// targets, and a failed attempt sets him fretting.
func TestNabuKeepsTheSignInCompany(t *testing.T) {
	templates, err := Templates()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		page string
		data map[string]any
		want []string
	}{
		{"login.html", map[string]any{"Lang": "fa", "Dir": "rtl", "Kind": ""}, []string{`piece="nabu-form"`, "/static/nabu.js", `data-anidoodle="email"`, `data-anidoodle="submit"`, "نابو، ربات نابو"}},
		{"login.html", map[string]any{"Lang": "en", "Dir": "ltr", "Kind": "email", "Error": "Wrong password"}, []string{`state="error"`, `data-anidoodle="password"`}},
		{"register.html", map[string]any{"Lang": "en", "Dir": "ltr", "Open": true}, []string{`piece="nabu-form"`, `data-anidoodle="password"`, `data-anidoodle="submit"`}},
	} {
		var out bytes.Buffer
		if err := templates.ExecuteTemplate(&out, c.page, c.data); err != nil {
			t.Fatal(err)
		}
		for _, wanted := range c.want {
			if !strings.Contains(out.String(), wanted) {
				t.Errorf("%s (%v) missing %q", c.page, c.data["Kind"], wanted)
			}
		}
	}
	if _, err := Static().Open("nabu.js"); err != nil {
		t.Fatal("the art the page loads is not embedded:", err)
	}
}
