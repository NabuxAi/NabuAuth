package config

import (
	"slices"
	"testing"
)

func TestCommanderSSHScopeIsIsolated(t *testing.T) {
	t.Setenv("NABUAUTH_ISSUER", "https://auth.nabuxai.com")
	c, err := Load("../../apps.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const scope = "commander:ssh"
	if c.Scopes[scope] == "" {
		t.Fatal("missing consent description")
	}
	found := false
	for _, app := range c.Apps {
		if app.ID != "nabu-commander-chatgpt" {
			if slices.Contains(app.Scopes, scope) {
				t.Errorf("unrelated client %s can request SSH", app.ID)
			}
			continue
		}
		found = true
		if !app.Public || !slices.Contains(app.Scopes, scope) || !slices.Contains(app.Scopes, "commander:terminal") {
			t.Error("Commander needs PKCE and distinct SSH and terminal scopes")
		}
	}
	if !found {
		t.Fatal("Commander Cloud client missing")
	}
}
