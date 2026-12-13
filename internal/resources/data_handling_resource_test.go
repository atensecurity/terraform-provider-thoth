package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
)

type dataHandlingAPI struct {
	mu   sync.Mutex
	puts []map[string]any
	// locked makes the server behave as a workspace that is already locked.
	locked bool
	// holdAll makes the server answer every PUT as Thoth answers an API key's
	// loosening change: 202, pending_approval, nothing stored.
	holdAll bool
}

const heldChangeID = "6751f0c2a1b2c3d4e5f60718"

func (a *dataHandlingAPI) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/tenant-a/thoth/settings/data-handling" {
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		current := map[string]any{"tool_arguments": "hash", "prompts": "drop", "default": true}
		if r.Method == http.MethodPut && a.holdAll {
			body := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			a.puts = append(a.puts, body)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "pending_approval", "change_id": heldChangeID, "kind": "data_handling", "approval_required": true,
				"expires_at": "2026-12-19T12:00:00Z", "content_hash": "abc",
				"loosens": []any{map[string]any{"field": "tool_arguments", "from": "hash", "to": "store"}, map[string]any{"field": "require_client_findings", "from": true, "to": false}},
			})
			return
		}
		if r.Method == http.MethodPut {
			body := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			a.puts = append(a.puts, body)
			current = stored(body)
			if a.locked {
				current["locked"] = true
			}
		} else if n := len(a.puts); n > 0 {
			current = stored(a.puts[n-1])
		}
		_ = json.NewEncoder(w).Encode(current)
	})
}

func stored(body map[string]any) map[string]any {
	return map[string]any{
		"tool_arguments": body["tool_arguments"], "prompts": body["prompts"], "default": false,
		"accept_local_scan": body["accept_local_scan"], "accepted_scanner_ruleset_hashes": body["accepted_scanner_ruleset_hashes"], "require_client_findings": body["require_client_findings"],
		"locked": body["locked"] == true,
	}
}

func newDataHandlingResource(t *testing.T, api *dataHandlingAPI) *dataHandlingResource {
	t.Helper()
	server := httptest.NewServer(api.handler(t))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	return &dataHandlingResource{client: c, tenantID: "tenant-a"}
}

func TestDataHandlingApplySendsBothChoices(t *testing.T) {
	api := &dataHandlingAPI{}
	r := newDataHandlingResource(t, api)

	got, err := r.apply(context.Background(), "store", "hash", false, []string{}, boolp(false), false)
	if err != nil {
		t.Fatal(err)
	}
	if got.ToolArguments.ValueString() != "store" || got.Prompts.ValueString() != "hash" || got.ID.ValueString() != "tenant-a" {
		t.Fatalf("unexpected state %+v", got)
	}
	if len(api.puts) != 1 || api.puts[0]["tool_arguments"] != "store" || api.puts[0]["prompts"] != "hash" {
		t.Fatalf("unexpected request %+v", api.puts)
	}
}

func TestDataHandlingDestroyRestoresThePrivateDefaults(t *testing.T) {
	api := &dataHandlingAPI{}
	r := newDataHandlingResource(t, api)
	if _, err := r.apply(context.Background(), "store", "store", true, []string{"abababababababababababababababababababababababababababababababab"}, boolp(true), false); err != nil {
		t.Fatal(err)
	}

	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: dataHandlingState(t, r, false)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("delete failed: %v", resp.Diagnostics)
	}
	last := api.puts[len(api.puts)-1]
	if last["tool_arguments"] != "hash" || last["prompts"] != "drop" {
		t.Fatalf("destroy should restore hash/drop, sent %+v", last)
	}
	hashes, _ := last["accepted_scanner_ruleset_hashes"].([]any)
	if last["accept_local_scan"] != false || len(hashes) != 0 {
		t.Fatalf("destroy should accept no local scan, sent %+v", last)
	}
	if _, sent := last["require_client_findings"]; sent {
		t.Fatalf("destroy must leave require_client_findings as it is (turning a protection off is not a default), sent %+v", last)
	}
}

func boolp(v bool) *bool { return &v }

// dataHandlingPlan is the plan Terraform builds for a configuration; requireUnknown leaves require_client_findings
// out of the configuration on a first apply (unknown until the server answers).
func dataHandlingPlan(t *testing.T, r *dataHandlingResource, toolArguments string, requireUnknown bool) tfsdk.Plan {
	t.Helper()
	var schemaResp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	model := flattenDataHandling(map[string]any{"tool_arguments": toolArguments, "prompts": "drop"}, "tenant-a")
	if requireUnknown {
		model.RequireClientFindings = types.BoolUnknown()
	}
	if diags := plan.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	return plan
}

// A change Thoth holds for an admin's approval fails the apply with the change's id, sets no state (so the next plan
// still shows the change, which is true: nothing was applied), and a second apply names the same change.
func TestDataHandlingApplyHeldForApprovalFailsWithTheChangeID(t *testing.T) {
	api := &dataHandlingAPI{holdAll: true}
	r := newDataHandlingResource(t, api)
	for attempt := 0; attempt < 2; attempt++ {
		var schemaResp resource.SchemaResponse
		r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Create(context.Background(), resource.CreateRequest{Plan: dataHandlingPlan(t, r, "store", false)}, resp)
		if !resp.Diagnostics.HasError() || resp.Diagnostics.ErrorsCount() != 1 {
			t.Fatalf("a held change must fail the apply, got %v", resp.Diagnostics)
		}
		d := resp.Diagnostics.Errors()[0]
		if !strings.Contains(d.Summary(), "awaits an admin's approval") || !strings.Contains(d.Summary(), heldChangeID) {
			t.Fatalf("the summary names the wait and the change, got %q", d.Summary())
		}
		for _, want := range []string{"did not apply", "tool_arguments, require_client_findings", "thothctl settings changes approve " + heldChangeID, "Nothing changed", "2026-12-19T12:00:00Z"} {
			if !strings.Contains(d.Detail(), want) {
				t.Fatalf("the detail should say %q, got %q", want, d.Detail())
			}
		}
		if !resp.State.Raw.IsNull() {
			t.Fatalf("a held change sets no state, got %v", resp.State.Raw)
		}
	}
	if len(api.puts) != 2 {
		t.Fatalf("each apply sends the change once, sent %+v", api.puts)
	}
}

func TestDataHandlingUpdateHeldForApprovalKeepsThePriorState(t *testing.T) {
	api := &dataHandlingAPI{holdAll: true}
	r := newDataHandlingResource(t, api)
	prior := dataHandlingState(t, r, false)
	resp := &resource.UpdateResponse{State: prior}
	r.Update(context.Background(), resource.UpdateRequest{Plan: dataHandlingPlan(t, r, "store", false), State: prior}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), heldChangeID) {
		t.Fatalf("a held update must fail with the change id, got %v", resp.Diagnostics)
	}
	var args types.String
	resp.State.GetAttribute(context.Background(), path.Root("tool_arguments"), &args)
	if args.ValueString() != "redact" {
		t.Fatalf("the state keeps what is in force (redact), got %q", args.ValueString())
	}
}

func TestDataHandlingDestroyHeldForApprovalWarnsAndStopsManaging(t *testing.T) {
	api := &dataHandlingAPI{holdAll: true}
	r := newDataHandlingResource(t, api)
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: dataHandlingState(t, r, false)}, resp)
	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("a held restore warns and does not fail the destroy, got %v", resp.Diagnostics)
	}
	if w := resp.Diagnostics.Warnings()[0]; !strings.Contains(w.Summary(), heldChangeID) || !strings.Contains(w.Detail(), "stopped managing") {
		t.Fatalf("the warning names the change and says Terraform stopped managing it, got %q / %q", w.Summary(), w.Detail())
	}
}

// Left out of the configuration, require_client_findings is not sent, so the workspace keeps its value (true for a
// new workspace) and the first apply of a configuration that never mentions it cannot turn it off.
func TestDataHandlingRequireClientFindingsLeftOutIsNotSent(t *testing.T) {
	api := &dataHandlingAPI{}
	r := newDataHandlingResource(t, api)
	var schemaResp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Create(context.Background(), resource.CreateRequest{Plan: dataHandlingPlan(t, r, "hash", true)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if _, sent := api.puts[0]["require_client_findings"]; sent {
		t.Fatalf("an unset require_client_findings must not be sent, sent %+v", api.puts[0])
	}
	attr := schemaResp.Schema.Attributes["require_client_findings"].(schema.BoolAttribute)
	if attr.Default != nil || len(attr.PlanModifiers) != 1 {
		t.Fatalf("require_client_findings has no static default and keeps its state when left out")
	}
}

func TestDataHandlingFlattenFallsBackToDefaults(t *testing.T) {
	got := flattenDataHandling(map[string]any{}, "tenant-a")
	if got.ToolArguments.ValueString() != "hash" || got.Prompts.ValueString() != "drop" {
		t.Fatalf("empty responses read as the private defaults, got %+v", got)
	}
	if got.AcceptLocalScan.ValueBool() || got.RequireClientFindings.ValueBool() || len(got.AcceptedScannerRulesetHashes.Elements()) != 0 {
		t.Fatalf("empty responses accept no local scan and require none, got %+v", got)
	}
}

func TestDataHandlingApplySendsTheLocalScanChoices(t *testing.T) {
	api := &dataHandlingAPI{}
	r := newDataHandlingResource(t, api)
	hash := strings.Repeat("ab", 32)

	got, err := r.apply(context.Background(), "drop", "drop", true, []string{hash}, boolp(true), false)
	if err != nil {
		t.Fatal(err)
	}
	if !got.AcceptLocalScan.ValueBool() || !got.RequireClientFindings.ValueBool() || len(got.AcceptedScannerRulesetHashes.Elements()) != 1 {
		t.Fatalf("unexpected state %+v", got)
	}
	sent := api.puts[0]
	hashes, _ := sent["accepted_scanner_ruleset_hashes"].([]any)
	if sent["accept_local_scan"] != true || sent["require_client_findings"] != true || len(hashes) != 1 || hashes[0] != hash {
		t.Fatalf("unexpected request %+v", sent)
	}
}

func TestDataHandlingSchemaRejectsMalformedHashes(t *testing.T) {
	resp := &resource.SchemaResponse{}
	(&dataHandlingResource{}).Schema(context.Background(), resource.SchemaRequest{}, resp)
	attribute := resp.Schema.Attributes["accepted_scanner_ruleset_hashes"].(schema.ListAttribute)
	for value, valid := range map[string]bool{strings.Repeat("ab", 32): true, strings.Repeat("AB", 32): false, "nope": false, strings.Repeat("ab", 31): false} {
		ok := true
		for _, v := range attribute.Validators {
			req := validator.ListRequest{Path: path.Root("accepted_scanner_ruleset_hashes"), ConfigValue: types.ListValueMust(types.StringType, []attr.Value{types.StringValue(value)})}
			out := &validator.ListResponse{}
			v.ValidateList(context.Background(), req, out)
			ok = ok && !out.Diagnostics.HasError()
		}
		if ok != valid {
			t.Fatalf("hash %q: valid=%v, want %v", value, ok, valid)
		}
	}
}

func TestDataHandlingApplySendsLockedOnlyWhenTrue(t *testing.T) {
	api := &dataHandlingAPI{}
	r := newDataHandlingResource(t, api)

	if _, err := r.apply(context.Background(), "hash", "drop", false, []string{}, boolp(false), false); err != nil {
		t.Fatal(err)
	}
	if _, sent := api.puts[0]["locked"]; sent {
		t.Fatalf("an unlocked configuration must not send locked, sent %+v", api.puts[0])
	}

	got, err := r.apply(context.Background(), "redact", "drop", false, []string{}, boolp(false), true)
	if err != nil {
		t.Fatal(err)
	}
	if api.puts[1]["locked"] != true || !got.Locked.ValueBool() {
		t.Fatalf("a locked configuration sends locked = true and reads it back, sent %+v state %+v", api.puts[1], got)
	}
}

func TestDataHandlingApplyRefusesToReportAnUnlockedStateForALockedWorkspace(t *testing.T) {
	api := &dataHandlingAPI{locked: true}
	r := newDataHandlingResource(t, api)
	_, err := r.apply(context.Background(), "hash", "drop", false, []string{}, boolp(false), false)
	if err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("a configuration without locked = true must fail on a locked workspace, got %v", err)
	}
}

func TestDataHandlingDestroyLeavesALockedWorkspaceAlone(t *testing.T) {
	api := &dataHandlingAPI{}
	r := newDataHandlingResource(t, api)
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: dataHandlingState(t, r, true)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("delete failed: %v", resp.Diagnostics)
	}
	if len(api.puts) != 0 {
		t.Fatalf("destroy must not change a locked workspace, sent %+v", api.puts)
	}
	if resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("destroy should warn that the lock stays, got %v", resp.Diagnostics)
	}
}

// dataHandlingState is a state the way Terraform holds it after an apply.
func dataHandlingState(t *testing.T, r *dataHandlingResource, locked bool) tfsdk.State {
	t.Helper()
	var schemaResp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema}
	model := flattenDataHandling(map[string]any{"tool_arguments": "redact", "prompts": "drop", "locked": locked}, "tenant-a")
	if diags := state.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	return state
}
