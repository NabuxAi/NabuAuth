package server

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"nabuauth/internal/config"
)

func TestCommanderSSHRequiresExplicitScope(t *testing.T) {
	allowed := []string{"openid", "commander:ssh", "profile", "commander:terminal"}
	defaults := defaultOAuthScopes(allowed)
	if !slices.Equal(defaults, []string{"openid", "profile", "commander:terminal"}) {
		t.Fatal("implicit grant changed or contains SSH")
	}
	if !slices.Equal(allowed, []string{"openid", "commander:ssh", "profile", "commander:terminal"}) {
		t.Fatal("registered scopes mutated")
	}
}

// Exercise consent and token issuance for the actual public client registration.
func TestCommanderSSHTokenRequiresExplicitRequest(t *testing.T) {
	t.Setenv("NABUAUTH_ISSUER", "https://auth.nabuxai.com")
	registry, err := config.Load("../../apps.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var redirect string
	ts, st := newTestServer(t, func(c *config.Config) {
		c.Scopes = registry.Scopes
		for _, app := range registry.Apps {
			if app.ID == commanderOAuthClient {
				c.Apps = append(c.Apps, app)
				redirect = app.RedirectURIs[0]
			}
		}
	})
	if redirect == "" {
		t.Fatal("missing Commander registration")
	}
	seedUser(t, st, "example@example.org", "local-test-passphrase")
	client := signIn(t, ts, "example@example.org", "local-test-passphrase")
	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	for _, scope := range []string{"openid profile", "openid profile commander:ssh", ""} {
		code := grantCode(t, ts, client, commanderOAuthClient, redirect, scope, challenge, "S256")
		if code == "" {
			t.Fatal("missing authorization code")
		}
		result := postForm(t, ts, "/oauth/token", url.Values{
			"client_id": {commanderOAuthClient}, "grant_type": {"authorization_code"},
			"redirect_uri": {redirect}, "code_verifier": {verifier}, "code": {code},
		})
		got, ok := result["scope"].(string)
		if !ok || !slices.Contains(strings.Fields(got), "openid") || slices.Contains(strings.Fields(got), "commander:ssh") != slices.Contains(strings.Fields(scope), "commander:ssh") {
			t.Fatalf("unexpected grant for %q, got %q", scope, got)
		}
	}
}
