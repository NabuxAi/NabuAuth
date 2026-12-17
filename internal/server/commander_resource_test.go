package server

import (
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestCommanderResourceBinding(t *testing.T) {
	for _, tc := range []struct {
		name, client string
		v            url.Values
		want         bool
	}{
		{"exact", commanderOAuthClient, url.Values{"resource": {commanderOAuthResource}}, true},
		{"fixed default", commanderOAuthClient, url.Values{}, true},
		{"empty", commanderOAuthClient, url.Values{"resource": {""}}, false},
		{"wrong", commanderOAuthClient, url.Values{"resource": {"https://other.example/mcp"}}, false},
		{"duplicate", commanderOAuthClient, url.Values{"resource": {commanderOAuthResource, commanderOAuthResource}}, false},
		{"legacy client", "legacy-client", url.Values{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validCommanderResource(tc.client, tc.v); got != tc.want {
				t.Fatalf("resource binding: %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCommanderSwitchPreservesAuthorization(t *testing.T) {
	q := url.Values{
		"client_id": {commanderOAuthClient}, "resource": {commanderOAuthResource},
		"state": {"opaque-state"}, "nonce": {"opaque-nonce"},
		"code_challenge": {"challenge"}, "code_challenge_method": {"S256"},
		"redirect_uri": {"https://chatgpt.com/connector_platform_oauth_redirect"},
		"scope": {"openid profile"}, "prompt": {"consent"}, "response_type": {"code"},
	}
	r := httptest.NewRequest("GET", "/oauth/authorize?"+q.Encode(), nil)
	u, err := url.Parse(switchAccountURL(r))
	if err != nil {
		t.Fatal(err)
	}
	q.Set("prompt", "login consent")
	if u.Path != "/oauth/authorize" || u.Query().Encode() != q.Encode() {
		t.Fatal("switch lost authorization parameters")
	}
}
