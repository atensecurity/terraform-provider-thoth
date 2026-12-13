package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
)

// mcpVendorHeldAPI answers every write as Thoth answers an API key's loosening MCP vendor change: 202,
// pending_approval, nothing stored.
type mcpVendorHeldAPI struct {
	mu      sync.Mutex
	methods []string
}

func (a *mcpVendorHeldAPI) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/tenant-a/thoth/mcp/vendors") {
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		a.mu.Lock()
		a.methods = append(a.methods, r.Method)
		a.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "pending_approval", "change_id": heldChangeID, "kind": "mcp_vendor", "target": "acme",
			"approval_required": true, "expires_at": "2026-12-20T12:00:00Z", "content_hash": "abc",
			"loosens": []any{map[string]any{"field": "approved", "from": false, "to": true}, map[string]any{"field": "capabilities", "from": []any{}, "to": []any{"*"}}},
		})
	})
}

func newMCPVendorHeldResource(t *testing.T, api *mcpVendorHeldAPI) *mcpVendorResource {
	t.Helper()
	server := httptest.NewServer(api.handler(t))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	return &mcpVendorResource{client: c, tenantID: "tenant-a"}
}

func mcpVendorTestModel(approved bool) mcpVendorModel {
	empty := mcpVendorModel{
		Capabilities:       types.ListNull(types.StringType),
		EgressAllowedHosts: types.ListNull(types.StringType),
		HostPatterns:       types.ListNull(types.StringType),
	}
	return flattenMCPVendor(context.Background(), map[string]any{
		"vendor_id": "acme", "display_name": "Acme", "approved": approved, "host_patterns": []any{"mcp.acme.example"},
	}, empty, "tenant-a")
}

func mcpVendorSchemaState(t *testing.T, r *mcpVendorResource) tfsdk.State {
	t.Helper()
	var schemaResp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
	return tfsdk.State{Schema: schemaResp.Schema}
}

func mcpVendorTestPlan(t *testing.T, r *mcpVendorResource, approved bool) tfsdk.Plan {
	t.Helper()
	state := mcpVendorSchemaState(t, r)
	plan := tfsdk.Plan{Schema: state.Schema}
	model := mcpVendorTestModel(approved)
	if diags := plan.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	return plan
}

// A registration Thoth holds for an admin's approval fails the apply with the change's id and sets no state; a second
// apply names the same change.
func TestMCPVendorCreateHeldForApprovalFailsWithTheChangeID(t *testing.T) {
	api := &mcpVendorHeldAPI{}
	r := newMCPVendorHeldResource(t, api)
	for attempt := 0; attempt < 2; attempt++ {
		resp := &resource.CreateResponse{State: mcpVendorSchemaState(t, r)}
		r.Create(context.Background(), resource.CreateRequest{Plan: mcpVendorTestPlan(t, r, true)}, resp)
		if resp.Diagnostics.ErrorsCount() != 1 {
			t.Fatalf("a held change must fail the apply, got %v", resp.Diagnostics)
		}
		d := resp.Diagnostics.Errors()[0]
		if !strings.Contains(d.Summary(), "MCP vendor change awaits an admin's approval") || !strings.Contains(d.Summary(), heldChangeID) {
			t.Fatalf("the summary names the wait and the change, got %q", d.Summary())
		}
		for _, want := range []string{"did not apply", "approved, capabilities", "thothctl settings changes approve " + heldChangeID, "Nothing changed"} {
			if !strings.Contains(d.Detail(), want) {
				t.Fatalf("the detail should say %q, got %q", want, d.Detail())
			}
		}
		if !resp.State.Raw.IsNull() {
			t.Fatalf("a held change sets no state, got %v", resp.State.Raw)
		}
	}
}

func TestMCPVendorUpdateHeldForApprovalKeepsThePriorState(t *testing.T) {
	api := &mcpVendorHeldAPI{}
	r := newMCPVendorHeldResource(t, api)
	prior := mcpVendorSchemaState(t, r)
	model := mcpVendorTestModel(false)
	if diags := prior.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	resp := &resource.UpdateResponse{State: prior}
	r.Update(context.Background(), resource.UpdateRequest{Plan: mcpVendorTestPlan(t, r, true), State: prior}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), heldChangeID) {
		t.Fatalf("a held update must fail with the change id, got %v", resp.Diagnostics)
	}
	var approved types.Bool
	resp.State.GetAttribute(context.Background(), path.Root("approved"), &approved)
	if approved.ValueBool() {
		t.Fatal("the state keeps what is in force (not approved)")
	}
}

func TestMCPVendorDestroyHeldForApprovalWarnsAndStopsManaging(t *testing.T) {
	api := &mcpVendorHeldAPI{}
	r := newMCPVendorHeldResource(t, api)
	state := mcpVendorSchemaState(t, r)
	model := mcpVendorTestModel(false)
	if diags := state.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("a held removal warns and does not fail the destroy, got %v", resp.Diagnostics)
	}
	if w := resp.Diagnostics.Warnings()[0]; !strings.Contains(w.Summary(), heldChangeID) || !strings.Contains(w.Detail(), "stopped managing") {
		t.Fatalf("the warning names the change and says Terraform stopped managing it, got %q / %q", w.Summary(), w.Detail())
	}
	if len(api.methods) != 1 || api.methods[0] != http.MethodDelete {
		t.Fatalf("one DELETE expected, got %v", api.methods)
	}
}
