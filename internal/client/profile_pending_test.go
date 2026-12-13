package client

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A governance profile change made with an API key is accepted (202) but held for a signed-in org admin. The provider
// must report it as not applied, naming the change, for an apply and for a revoke.
const heldProfileBody = `{"change_id":"0123456789abcdef01234568","status":"pending_approval","kind":"profile_selection","target":"agent-a","approval_required":true,"loosens":[{"field":"profile_id"}],"expires_at":"2026-12-20T00:00:00Z"}`

func TestProfileApplyAndRevokeReportAHeldChange(t *testing.T) {
	t.Parallel()
	c := heldClient(t, heldProfileBody)
	_, err := c.ApplyPackToAgent(context.Background(), "agent-a", map[string]any{"pack_id": "coding-agent"})
	var pending *SettingsChangePendingError
	if !errors.As(err, &pending) || pending.ChangeID != "0123456789abcdef01234568" {
		t.Fatalf("ApplyPackToAgent() error = %v, want the held change", err)
	}
	if !strings.Contains(err.Error(), "profile_id") || !strings.Contains(err.Error(), "Nothing changed") {
		t.Fatalf("the error says what waits and that nothing changed: %v", err)
	}
	_, err = c.RevokePackFromAgent(context.Background(), "agent-a", "coding-agent")
	if !errors.As(err, &pending) {
		t.Fatalf("RevokePackFromAgent() error = %v, want the held change", err)
	}
}
