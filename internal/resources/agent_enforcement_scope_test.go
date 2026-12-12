package resources

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
)

// Thoth refuses enforce for an agent with no approved scope, since every call would be refused. The provider shows
// the refusal as the apply error, and a destroy (which would return the agent to enforce) leaves it with a warning.
func newScopeRefusingEnforcementResource(t *testing.T) *agentEnforcementResource {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPut && body["enforcement_mode"] == "enforce" {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": "agent_scope_required_for_enforce",
				"message": "Agent billing has no approved scope, so in enforce every one of its calls would be refused " +
					"(the identity check needs a privilege scope). Give it a scope first: set approved_scope on its Terraform thoth_agent resource. An approved scope lets the agent's calls pass the identity check in enforce; it does not let a tool run without a hold.",
				"agent_ids": []string{"billing"},
				"setting":   "approved_scope",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"agent_id": "billing", "enforcement_mode": body["enforcement_mode"], "high_risk_action": "hold", "after_decline": "raise", "after_decline_minutes": 30})
	}))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	return &agentEnforcementResource{client: c}
}

func enforcementPlan(mode string) agentEnforcementModel {
	return agentEnforcementModel{
		AgentID: types.StringValue("billing"), EnforcementMode: types.StringValue(mode), HighRiskAction: types.StringValue("hold"),
		AfterDecline: types.StringValue("raise"), AfterDeclineMin: types.Int64Value(30),
	}
}

func TestAgentEnforcementApplyShowsTheScopeRefusal(t *testing.T) {
	r := newScopeRefusingEnforcementResource(t)
	_, err := r.apply(context.Background(), enforcementPlan("enforce"))
	if err == nil || !isAgentScopeRequired(err) {
		t.Fatalf("expected the scope refusal, got %v", err)
	}
	for _, want := range []string{"409 agent_scope_required_for_enforce", "has no approved scope", "approved_scope"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("apply error %q should contain %q", err, want)
		}
	}
	if _, err := r.apply(context.Background(), enforcementPlan("observe")); err != nil {
		t.Fatalf("observe is unaffected: %v", err)
	}
	if isAgentScopeRequired(errors.New("agent_scope_required_for_enforce")) {
		t.Fatal("only Thoth's coded refusal counts")
	}
}

func TestAgentEnforcementDestroyLeavesAScopelessAgentWithAWarning(t *testing.T) {
	r := newScopeRefusingEnforcementResource(t)
	var schemaResp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema}
	model := flattenAgentEnforcement(map[string]any{"enforcement_mode": "observe"}, "billing")
	if diags := state.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("destroy must not fail: %v", resp.Diagnostics)
	}
	if resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("destroy should warn that the agent keeps its mode, got %v", resp.Diagnostics)
	}
}
