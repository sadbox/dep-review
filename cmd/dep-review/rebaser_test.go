package main

import (
	"testing"

	"github.com/sadbox/dep-review/internal/land"
)

// Without a rebase token nobody asks Dependabot, and with one the asker
// holds that token and no other (spec section 11, amendment 84).
func TestRebaser(t *testing.T) {
	if r := rebaser(""); r != nil {
		t.Errorf("no token: %#v, want nobody to ask as", r)
	}
	t.Setenv("GH_TOKEN", "the-apps-token")
	r, ok := rebaser("a-users-token").(*land.UserRebaser)
	if !ok || r == nil || r.GitHub == nil || r.GitHub.Token != "a-users-token" {
		t.Errorf("a token: %#v", r)
	}
}
