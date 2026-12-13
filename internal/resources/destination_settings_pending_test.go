package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// heldSettingsServer answers GET /thoth/settings with stored destinations and every PUT with a held change of kind.
func heldSettingsServer(t *testing.T, kind string) (*client.Client, *int) {
	t.Helper()
	writes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if req.URL.Path != "/test/thoth/settings" {
			t.Errorf("path %s", req.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if req.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"webhook": map[string]any{"enabled": true, "url": "https://hooks.example.com", "secret": "[redacted credential]"},
				"siem":    map[string]any{"provider": "splunk", "webhook": map[string]any{"enabled": true, "url": "https://siem.example.com", "secret": "[redacted credential]", "provider": "splunk"}},
			})
			return
		}
		writes++
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"change_id":"0123456789abcdef01234567","status":"pending_approval","kind":"` + kind + `","loosens":[{"field":"x"}],"expires_at":"2026-12-20T00:00:00Z","approval_required":true}`))
	}))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "test", APIKey: "fixture", RetryMaxAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	return c, &writes
}

// A key's apply that turns off or moves the SIEM destination is held by Thoth: the apply fails naming the pending
// change and no state is set, so the next plan still shows the change until an admin approves it.
func TestSIEMSettingsApplyHeldForApprovalFailsWithTheChangeID(t *testing.T) {
	c, writes := heldSettingsServer(t, "siem_destination")
	r := &siemSettingsResource{client: c, tenantID: "test"}
	var d diag.Diagnostics
	plan := siemSettingsModel{SIEMWebhookEnabled: types.BoolValue(false), SIEMWebhookURL: types.StringValue("https://siem.example.com")}
	_, ok := r.apply(context.Background(), plan, plan, &d)
	if ok || !d.HasError() || *writes != 1 {
		t.Fatalf("%d %v", *writes, d)
	}
	if got := d.Errors()[0].Summary(); got != "SIEM destination change awaits an admin's approval (0123456789abcdef01234567)" {
		t.Fatal(got)
	}
	if !strings.Contains(d.Errors()[0].Detail(), "Nothing changed") {
		t.Fatal(d.Errors()[0].Detail())
	}
}

func TestWebhookSettingsApplyHeldForApprovalFailsWithTheChangeID(t *testing.T) {
	c, writes := heldSettingsServer(t, "webhook_destination")
	r := &webhookSettingsResource{client: c, tenantID: "test"}
	var d diag.Diagnostics
	plan := webhookSettingsModel{WebhookEnabled: types.BoolValue(true), WebhookURL: types.StringValue("https://other.example.com")}
	_, ok := r.apply(context.Background(), plan, plan, &d)
	if ok || !d.HasError() || *writes != 1 {
		t.Fatalf("%d %v", *writes, d)
	}
	if got := d.Errors()[0].Summary(); got != "Alert webhook change awaits an admin's approval (0123456789abcdef01234567)" {
		t.Fatal(got)
	}
}
