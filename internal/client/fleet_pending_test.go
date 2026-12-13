package client

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A fleet change made with an API key that loosens the fleet is accepted (202) but held for a signed-in org admin.
// The provider must report it as not applied, naming the change, for an update and for a delete.
const heldFleetBody = `{"change_id":"0123456789abcdef01234567","status":"pending_approval","kind":"fleet","target":"flt_1","approval_required":true,"loosens":[{"field":"rollout_pct"}],"expires_at":"2026-12-20T00:00:00Z"}`

func TestFleetUpdateAndDeleteReportAHeldChange(t *testing.T) {
	t.Parallel()
	c := heldClient(t, heldFleetBody)
	_, err := c.UpdateFleet(context.Background(), "flt_1", map[string]any{"rollout_pct": 10})
	var pending *SettingsChangePendingError
	if !errors.As(err, &pending) || pending.ChangeID != "0123456789abcdef01234567" {
		t.Fatalf("UpdateFleet() error = %v, want the held change", err)
	}
	if !strings.Contains(err.Error(), "rollout_pct") || !strings.Contains(err.Error(), "Nothing changed") {
		t.Fatalf("the error says what waits and that nothing changed: %v", err)
	}
	err = c.DeleteFleet(context.Background(), "flt_1")
	if !errors.As(err, &pending) {
		t.Fatalf("DeleteFleet() error = %v, want the held change", err)
	}
}
