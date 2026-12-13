package client

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A change made with an API key to an existing agent's owner or a wider approved scope is accepted (202) but held for
// a signed-in org admin. The provider must report it as not applied, naming the change.
const heldAgentBody = `{"change_id":"0123456789abcdef01234568","status":"pending_approval","kind":"agent_registration","target":"agent-a","approval_required":true,"loosens":[{"field":"owner_email"},{"field":"approved_scope"}],"expires_at":"2026-12-20T00:00:00Z"}`

func TestRegisterAgentReportsAHeldChange(t *testing.T) {
	t.Parallel()
	c := heldClient(t, heldAgentBody)
	_, err := c.RegisterAgent(context.Background(), "agent-a", "Agent A", "new@example.com", []string{"orders.list"})
	var pending *SettingsChangePendingError
	if !errors.As(err, &pending) || pending.ChangeID != "0123456789abcdef01234568" {
		t.Fatalf("RegisterAgent() error = %v, want the held change", err)
	}
	if !strings.Contains(err.Error(), "owner_email, approved_scope") || !strings.Contains(err.Error(), "Nothing changed") {
		t.Fatalf("the error says what waits and that nothing changed: %v", err)
	}
}
