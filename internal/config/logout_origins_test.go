package config

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// The Iran NabuCRM deployment answers on several hosts and signs out through
// post_logout_redirect_uri=<its own origin>. NabuAuth only bounces back to an
// origin some registered app owns, so every host that deployment serves has
// to appear on the nabucrm client, or logout there ends on "Redirect not
// allowed" instead of the app.
func TestEveryNabuCRMHostCanReturnFromLogout(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "apps.yaml"))
	if err != nil {
		t.Fatalf("loading apps.yaml: %v", err)
	}
	app, ok := cfg.App("nabucrm")
	if !ok {
		t.Fatal("apps.yaml has no nabucrm client")
	}
	owned := map[string]bool{}
	for _, raw := range append([]string{app.URL}, app.RedirectURIs...) {
		if u, err := url.Parse(raw); err == nil && u.Scheme == "https" {
			owned[strings.ToLower(u.Host)] = true
		}
	}
	for _, host := range []string{
		"crm.nabuxai.com",
		"os.nabuxai.com",
		"crm.nabuxai.ir",
		"pay.nabuxai.ir",
		"desk.nabuxai.ir",
		"nabucrm.ir",
		"www.nabucrm.ir",
	} {
		if !owned[host] {
			t.Errorf("https://%s is not a registered nabucrm origin; logout there cannot return", host)
		}
	}
}
