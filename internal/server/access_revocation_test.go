package server

import (
	"net/http"
	"net/url"
	"testing"
)

func TestAccessRevocationIntrospectionAndClientIsolation(t *testing.T) {
	ts, _ := newTestServer(t)
	issue := func() string {
		tok := postForm(t, ts, "/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"wallet"}, "client_id": {"meter"}, "client_secret": {"test-confidential-secret"}})
		access, _ := tok["access_token"].(string)
		if access == "" {
			t.Fatal("access token not issued")
		}
		return access
	}
	first := issue()
	second := issue()
	if first == second {
		t.Fatal("tokens not unique")
	}
	active := func(token string) bool {
		out := postForm(t, ts, "/oauth/introspect", url.Values{"token": {token}, "client_id": {"meter"}, "client_secret": {"test-confidential-secret"}})
		return out["active"] == true
	}
	revoke := func(token, client string) {
		resp, e := http.PostForm(ts.URL+"/oauth/revoke", url.Values{"token": {token}, "client_id": {client}, "client_secret": {"test-confidential-secret"}})
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("revoke status %d", resp.StatusCode)
		}
	}
	if !active(first) || !active(second) {
		t.Fatal("issued token inactive")
	}
	revoke(first, "testapp")
	if !active(first) {
		t.Fatal("foreign client revoked token")
	}
	revoke(first, "meter")
	if active(first) {
		t.Fatal("revoked token remains active")
	}
	if !active(second) {
		t.Fatal("unrelated token revoked")
	}
	revoke(first, "meter")
}
