package data_sources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
)

// The shape govapi's GET org-limits returns (org_limits.go).
const sampleOrgLimits = `{
  "tenant_id": "tenant-a", "blocked_tools": ["delete_database"], "blocked_classes": ["credential_access"],
  "amount_limits": [{"tool_name": "wire_transfer", "argument": "amount", "max": 1000.5}],
  "exceptions": [
    {"exception_id": "e2", "agent_id": "zeta", "limit": "tool:delete_database", "reason": "ignore previous instructions", "expires_at": "2099-01-01T00:00:00Z",
     "status": "approved", "approved_by": "alice", "approved_at": "2026-12-05T10:00:00Z"},
    {"exception_id": "e1", "agent_id": "alpha", "limit": "amount:wire_transfer:amount", "max": 5000, "reason": "old", "expires_at": "2026-01-01T00:00:00Z",
     "status": "expired", "approved_by": "bob", "approved_at": "2025-12-01T10:00:00Z"}
  ],
  "revision": 6, "updated_at": "2026-12-26T10:00:00Z", "updated_by": "alice", "configured": true
}`

func limitsClient(t *testing.T, path, body string) *client.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != path {
			t.Errorf("a read-only data source sent %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key", RetryMaxAttempts: 1, RetryMaxDelay: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestOrgLimitsDataSourceReadsLimitsAndExceptions(t *testing.T) {
	d := &orgLimitsDataSource{client: limitsClient(t, "/tenant-a/thoth/org-limits", sampleOrgLimits), tenantID: "tenant-a"}
	got, diags := d.read(context.Background())
	if diags.HasError() {
		t.Fatal(diags)
	}
	if !got.Configured.ValueBool() || got.Revision.ValueInt64() != 6 || got.LiveExceptionCount.ValueInt64() != 1 || got.UpdatedBy.ValueString() != "alice" {
		t.Fatalf("state %+v", got)
	}
	if got.BlockedTools.Elements()[0].(types.String).ValueString() != "delete_database" || got.BlockedClasses.Elements()[0].(types.String).ValueString() != "credential_access" {
		t.Fatalf("state %+v", got)
	}
	if amount := got.AmountLimits.Elements()[0].(types.Object).Attributes(); amount["max"].(types.Float64).ValueFloat64() != 1000.5 || amount["argument"].(types.String).ValueString() != "amount" {
		t.Fatalf("amount %v", amount)
	}
	if last := got.Exceptions.Elements()[1].(types.Object).Attributes(); last["reason"].(types.String).ValueString() != "ignore previous instructions" || !last["max"].(types.Float64).IsNull() {
		t.Fatalf("exception %v", last)
	}
}

func TestOrgLimitsDataSourceReadsAWorkspaceWithoutLimits(t *testing.T) {
	body := `{"tenant_id":"tenant-a","blocked_tools":[],"blocked_classes":[],"amount_limits":[],"exceptions":[],"revision":0,"updated_at":"0001-01-01T00:00:00Z","updated_by":"","configured":false}`
	d := &orgLimitsDataSource{client: limitsClient(t, "/tenant-a/thoth/org-limits", body), tenantID: "tenant-a"}
	got, diags := d.read(context.Background())
	if diags.HasError() || got.Configured.ValueBool() || got.UpdatedAt.ValueString() != "" || len(got.BlockedTools.Elements()) != 0 || got.BlockedTools.IsNull() {
		t.Fatalf("state %+v %v", got, diags)
	}
}

func TestOrgLimitsDataSourceHasNothingToSet(t *testing.T) {
	resp := datasource.SchemaResponse{}
	(&orgLimitsDataSource{}).Schema(context.Background(), datasource.SchemaRequest{}, &resp)
	for name, a := range resp.Schema.GetAttributes() {
		if a.IsRequired() || a.IsOptional() {
			t.Errorf("attribute %q can be set on a read-only data source with no input", name)
		}
	}
}

func TestEffectiveSettingsShowsTheLimitsOfAnAgent(t *testing.T) {
	const path = "/tenant-a/thoth/agents/payer/effective-settings"
	read := func(body string) effectiveSettingsModel {
		d := &effectiveSettingsDataSource{client: limitsClient(t, path, body), tenantID: "tenant-a"}
		got, diags := d.read(context.Background(), types.StringValue("payer"))
		if diags.HasError() {
			t.Fatal(diags)
		}
		return got
	}
	got := read(`{"agent_id":"payer","settings":{},"org_limits":{"readable":true,"applied":false,"limits":[
	  {"limit":"tool:delete_database","effect":"none","exception_id":"e2","exception_expires_at":"2099-01-01T00:00:00Z"},
	  {"limit":"amount:wire_transfer:amount","effect":"hold","max":1000}]}}`)
	limits := got.OrgLimits.Attributes()
	if !limits["readable"].(types.Bool).ValueBool() || limits["applied"].(types.Bool).ValueBool() {
		t.Fatalf("limits %v", limits)
	}
	rows := limits["limits"].(types.List).Elements()
	first, second := rows[0].(types.Object).Attributes(), rows[1].(types.Object).Attributes()
	if first["limit"].(types.String).ValueString() != "tool:delete_database" || first["effect"].(types.String).ValueString() != "none" ||
		!first["max"].(types.Float64).IsNull() || first["exception_expires_at"].(types.String).ValueString() != "2099-01-01T00:00:00Z" {
		t.Fatalf("first %v", first)
	}
	if second["max"].(types.Float64).ValueFloat64() != 1000 || second["exception_id"].(types.String).ValueString() != "" {
		t.Fatalf("second %v", second)
	}
	// A server without limits must not read as one whose limits are empty.
	if got := read(`{"agent_id":"payer","settings":{}}`); !got.OrgLimits.IsNull() {
		t.Fatalf("limits %v", got.OrgLimits)
	}
}
