package server

import (
	"slices"
	"testing"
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
