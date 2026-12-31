package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"nabuauth/internal/config"
)

func TestOnNabuDomain(t *testing.T) {
	plain := []string{"openid", "profile", "email"}
	for _, c := range []struct {
		redirect string
		scopes   []string
		want     bool
	}{
		{"https://dana.nabuxai.com/api/auth/callback/nabuauth", plain, true},
		{"https://nabuxai.com/callback", plain, true},
		{"https://DANA.nabuxai.com/callback", plain, true},
		{"http://dana.nabuxai.com/callback", plain, false},
		{"https://evilnabuxai.com/callback", plain, false},
		{"https://nabuxai.com.evil.example/callback", plain, false},
		{"https://nabuxai.com@evil.example/callback", plain, false},
		{"https://evil.example/?x=.nabuxai.com", plain, false},
		{"https://chatgpt.com/connector_platform_oauth_redirect", plain, false},
		{"nabuos://auth", plain, false},
		{"https://dana.nabuxai.com/callback", []string{"openid", "wallet.write"}, false},
	} {
		if got := onNabuDomain(c.redirect, c.scopes); got != c.want {
			t.Errorf("onNabuDomain(%q, %v) = %v, want %v", c.redirect, c.scopes, got, c.want)
		}
	}
}

// A registered app on Nabu's own domain opens with no approval screen, with no
// flag in apps.yaml; its other addresses still ask.
func TestAnAppOnNabuDomainSignsInWithoutTheScreen(t *testing.T) {
	const home, away = "https://dana.nabuxai.com/callback", "https://away.example/callback"
	ts, st := newTestServer(t, func(c *config.Config) {
		c.Apps = append(c.Apps, config.App{
			ID: "nabu-site", Name: "Nabu Site", URL: "https://dana.nabuxai.com",
			RedirectURIs: []string{home, away},
			Scopes:       []string{"openid", "profile", "email"},
			SecretEnv:    "TEST_SECRET_CONFIDENTIAL",
		})
	})
	seedUser(t, st, "user@nabuxai.com", "correct-horse-battery")
	client := signIn(t, ts, "user@nabuxai.com", "correct-horse-battery")
	query := func(redirect string, extra url.Values) url.Values {
		q := authorizeQuery(extra)
		q.Set("client_id", "nabu-site")
		q.Set("redirect_uri", redirect)
		return q
	}

	if loc := authorizeLocation(t, client, ts.URL, query(away, url.Values{"prompt": {"none"}})); loc.Query().Get("error") != "consent_required" {
		t.Fatalf("an address outside the domain got %s, want consent_required", loc)
	}
	if loc := authorizeLocation(t, client, ts.URL, query(home, nil)); loc.Host != "dana.nabuxai.com" || loc.Query().Get("code") == "" {
		t.Fatalf("an address on the domain got %s, want a code with no approval screen", loc)
	}

	resp, err := client.Get(ts.URL + "/oauth/authorize?" + query("https://other.nabuxai.com/callback", nil).Encode())
	if err != nil {
		t.Fatal(err)
	}
	if page := readBody(t, resp); resp.StatusCode != http.StatusBadRequest || strings.Contains(page, "code=") {
		t.Fatalf("an unregistered address on the domain got %d, want 400", resp.StatusCode)
	}
}
