package server

import (
	"net/http"
	"net/url"
	"testing"
)

// Exercise real authorization-code tokens for two independent users.
// Revoking one token must not affect another account or a second token
// belonging to the same account.
func TestUserAccessRevocationIsolation(t *testing.T) {
	ts, st := newTestServer(t)
	const password = "correct-horse-battery"
	const firstEmail = "revocation-first@example.test"
	const secondEmail = "revocation-second@example.test"
	seedUser(t, st, firstEmail, password)
	seedUser(t, st, secondEmail, password)

	issue := func(email string) string {
		t.Helper()
		browser := signIn(t, ts, email, password)
		code := grantCode(t, ts, browser, "testapp", "http://app.test/callback", "openid profile", pkceChallenge, "S256")
		tok := postForm(t, ts, "/oauth/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {code},
			"code_verifier": {pkceVerifier}, "redirect_uri": {"http://app.test/callback"},
			"client_id": {"testapp"}, "client_secret": {"test-confidential-secret"},
		})
		access, _ := tok["access_token"].(string)
		if access == "" {
			t.Fatal("access token not issued")
		}
		return access
	}
	a, a2, b := issue(firstEmail), issue(firstEmail), issue(secondEmail)
	if a == a2 || a == b || a2 == b {
		t.Fatal("access tokens are not unique")
	}
	introspect := func(token string) map[string]any {
		t.Helper()
		return postForm(t, ts, "/oauth/introspect", url.Values{
			"token": {token}, "client_id": {"meter"},
			"client_secret": {"test-confidential-secret"},
		})
	}
	beforeA, beforeA2, beforeB := introspect(a), introspect(a2), introspect(b)
	subA, _ := beforeA["sub"].(string)
	subB, _ := beforeB["sub"].(string)
	if beforeA["active"] != true || beforeA2["active"] != true || beforeB["active"] != true ||
		subA == "" || subB == "" || subA == subB || beforeA2["sub"] != subA {
		t.Fatal("initial user identities are not isolated")
	}
	revoke := func(client string) {
		t.Helper()
		resp, err := http.PostForm(ts.URL+"/oauth/revoke", url.Values{
			"token": {a}, "client_id": {client},
			"client_secret": {"test-confidential-secret"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("revoke status %d", resp.StatusCode)
		}
	}
	revoke("meter")
	if introspect(a)["active"] != true {
		t.Fatal("foreign client revoked access")
	}
	revoke("testapp")
	if introspect(a)["active"] != false || introspect(a2)["active"] != true || introspect(b)["active"] != true {
		t.Fatal("revocation affected an unrelated token or failed to revoke the target")
	}
}
