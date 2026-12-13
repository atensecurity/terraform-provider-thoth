package client

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A compliance pack or override change made with an API key that loosens the agent's policy is accepted (202) but held
// for a signed-in org admin. The provider must report it as not applied, naming the change, for an apply and a revoke.
const heldCompliancePackBody = `{"change_id":"0123456789abcdef01234569","status":"pending_approval","kind":"compliance_pack","target":"agent-a","approval_required":true,"loosens":[{"field":"thresholds.step_up_score"}],"expires_at":"2026-12-20T00:00:00Z"}`

func TestCompliancePackApplyAndRevokeReportAHeldChange(t *testing.T) {
	t.Parallel()
	c := heldClient(t, heldCompliancePackBody)
	_, err := c.ApplyPackToAgent(context.Background(), "agent-a", map[string]any{"pack_id": "hipaa", "overrides": map[string]any{"thresholds": map[string]any{"step_up_score": 80}}})
	var pending *SettingsChangePendingError
	if !errors.As(err, &pending) || pending.ChangeID != "0123456789abcdef01234569" {
		t.Fatalf("ApplyPackToAgent() error = %v, want the held change", err)
	}
	if !strings.Contains(err.Error(), "thresholds.step_up_score") || !strings.Contains(err.Error(), "Nothing changed") {
		t.Fatalf("the error says what waits and that nothing changed: %v", err)
	}
	_, err = c.RevokePackFromAgent(context.Background(), "agent-a", "hipaa")
	if !errors.As(err, &pending) {
		t.Fatalf("RevokePackFromAgent() error = %v, want the held change", err)
	}
}
