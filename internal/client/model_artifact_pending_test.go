package client

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A model artifact change made with an API key that loosens is accepted (202) but held for a signed-in org admin. The
// provider must report it as not applied, naming the change, for every lifecycle step a key may take.
const heldModelArtifactBody = `{"change_id":"0123456789abcdef01234567","status":"pending_approval","kind":"model_artifact","target":"fraud-1","approval_required":true,"loosens":[{"field":"screening_status"}],"expires_at":"2026-12-20T00:00:00Z"}`

func TestModelArtifactStepsReportAHeldChange(t *testing.T) {
	t.Parallel()
	c := heldClient(t, heldModelArtifactBody)
	ctx := context.Background()
	steps := map[string]func() error{
		"register": func() error {
			_, err := c.CreateModelArtifact(ctx, map[string]any{"model_name": "m"})
			return err
		},
		"screen": func() error {
			_, err := c.ScreenModelArtifact(ctx, "fraud-1", map[string]any{"screening_status": "passed"})
			return err
		},
		"verify": func() error {
			_, err := c.VerifyModelArtifactProvenance(ctx, "fraud-1", map[string]any{"status": "verified"})
			return err
		},
		"activate": func() error {
			_, err := c.ActivateModelArtifact(ctx, "fraud-1")
			return err
		},
	}
	for name, step := range steps {
		err := step()
		var pending *SettingsChangePendingError
		if !errors.As(err, &pending) || pending.ChangeID != "0123456789abcdef01234567" {
			t.Fatalf("%s: error = %v, want the held change", name, err)
		}
		if !strings.Contains(err.Error(), "screening_status") || !strings.Contains(err.Error(), "Nothing changed") {
			t.Fatalf("%s: the error says what waits and that nothing changed: %v", name, err)
		}
	}
}
