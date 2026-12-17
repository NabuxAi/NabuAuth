package config

import "testing"

// The NabuMotion desktop app signs in through the system browser and a loopback
// port of its own. Those redirects are only safe on a public client, where PKCE
// (S256) is enforced, so the test holds both together.
func TestNabuMotionDesktopSignIn(t *testing.T) {
	t.Setenv("NABUAUTH_ISSUER", "https://auth.nabuxai.com")
	cfg, err := Load("../../apps.yaml")
	if err != nil {
		t.Fatalf("load apps.yaml: %v", err)
	}
	for _, app := range cfg.Apps {
		if app.ID != "nabumotion" {
			continue
		}
		if !app.Public {
			t.Fatal("nabumotion lists loopback redirects, so it must stay a public client (PKCE enforced)")
		}
		want := map[string]bool{
			"http://127.0.0.1:47391/auth/nabu/callback": false,
			"http://127.0.0.1:47392/auth/nabu/callback": false,
		}
		for _, uri := range app.RedirectURIs {
			if _, ok := want[uri]; ok {
				want[uri] = true
			}
		}
		for uri, found := range want {
			if !found {
				t.Errorf("redirect %s is missing: the desktop app's sign-in would be refused", uri)
			}
		}
		return
	}
	t.Fatal("no nabumotion app in apps.yaml")
}
