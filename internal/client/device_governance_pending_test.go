package client

import (
	"context"
	"errors"
	"testing"
)

// A device governance change made with an API key that loosens is accepted (202) but held for a signed-in org admin.
// The provider must report it as not applied, naming the change.
const heldDeviceBody = `{"change_id":"0123456789abcdef01234567","status":"pending_approval","kind":"device_governance","target":"mdm_provider:jamf","approval_required":true,"loosens":[{"field":"enabled"}],"expires_at":"2026-12-20T00:00:00Z"}`

func TestDeviceGovernanceUpsertsReportAHeldChange(t *testing.T) {
	t.Parallel()
	c := heldClient(t, heldDeviceBody)
	for name, call := range map[string]func() error{
		"mdm provider": func() error {
			_, err := c.UpsertMDMProvider(context.Background(), map[string]any{"provider": "jamf", "enabled": false})
			return err
		},
		"browser provider": func() error {
			_, err := c.UpsertBrowserProvider(context.Background(), map[string]any{"provider": "chrome", "enabled": false})
			return err
		},
		"browser policy": func() error {
			_, err := c.UpsertBrowserPolicy(context.Background(), map[string]any{"policy_id": "p", "active": false})
			return err
		},
	} {
		var pending *SettingsChangePendingError
		if err := call(); !errors.As(err, &pending) || pending.ChangeID != "0123456789abcdef01234567" {
			t.Fatalf("%s: error = %v, want the held change", name, err)
		}
	}
}
