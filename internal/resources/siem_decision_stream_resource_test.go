package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
)

type siemStreamAPI struct {
	mu   sync.Mutex
	puts []map[string]any
	// holdAll answers every PUT as Thoth answers an API key's narrowing change: 202, pending_approval.
	holdAll bool
}

func (a *siemStreamAPI) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/tenant-a/thoth/settings/siem/decision-stream" {
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if r.Method == http.MethodPut && a.holdAll {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "pending_approval", "change_id": heldChangeID, "kind": "siem_decision_stream", "approval_required": true,
				"expires_at": "2026-12-20T12:00:00Z", "content_hash": "abc",
				"loosens": []any{map[string]any{"field": "enabled", "from": true, "to": false}},
			})
			return
		}
		current := map[string]any{"enabled": false, "decisions": "non_allow", "allow_sample_rate": 1.0,
			"delivery": map[string]any{"destination_configured": true, "failed_last_24h": 0}}
		if r.Method == http.MethodPut {
			body := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			a.puts = append(a.puts, body)
		}
		if n := len(a.puts); n > 0 {
			for key, value := range a.puts[n-1] {
				current[key] = value
			}
		}
		_ = json.NewEncoder(w).Encode(current)
	})
}

func newSIEMStreamResource(t *testing.T, api *siemStreamAPI) *siemDecisionStreamResource {
	t.Helper()
	server := httptest.NewServer(api.handler(t))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	return &siemDecisionStreamResource{client: c, tenantID: "tenant-a"}
}

func TestSIEMDecisionStreamApplySendsTheWholeChoice(t *testing.T) {
	api := &siemStreamAPI{}
	r := newSIEMStreamResource(t, api)
	got, err := r.apply(context.Background(), siemDecisionStreamModel{
		Enabled: types.BoolValue(true), Decisions: types.StringValue("all"), AllowSampleRate: types.Float64Value(0.25),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled.ValueBool() || got.Decisions.ValueString() != "all" || got.AllowSampleRate.ValueFloat64() != 0.25 || got.ID.ValueString() != "tenant-a" {
		t.Fatalf("unexpected state %+v", got)
	}
	if len(api.puts) != 1 || api.puts[0]["enabled"] != true || api.puts[0]["decisions"] != "all" || api.puts[0]["allow_sample_rate"] != 0.25 {
		t.Fatalf("unexpected request %+v", api.puts)
	}
}

func TestSIEMDecisionStreamDestroyTurnsItOff(t *testing.T) {
	api := &siemStreamAPI{}
	r := newSIEMStreamResource(t, api)
	if _, err := r.apply(context.Background(), siemDecisionStreamModel{
		Enabled: types.BoolValue(true), Decisions: types.StringValue("all"), AllowSampleRate: types.Float64Value(0.5),
	}); err != nil {
		t.Fatal(err)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("delete failed: %v", resp.Diagnostics)
	}
	last := api.puts[len(api.puts)-1]
	if last["enabled"] != false || last["decisions"] != "non_allow" || last["allow_sample_rate"] != 1.0 {
		t.Fatalf("destroy should turn the stream off with defaults, sent %+v", last)
	}
}

func TestSIEMDecisionStreamFlattenDefaults(t *testing.T) {
	got := flattenSIEMDecisionStream(map[string]any{}, "tenant-a")
	if got.Enabled.ValueBool() || got.Decisions.ValueString() != "non_allow" || got.AllowSampleRate.ValueFloat64() != 1 {
		t.Fatalf("empty responses read as off with defaults, got %+v", got)
	}
}

// A change Thoth holds for an admin's approval fails the apply with the change's id and sets no state.
func TestSIEMDecisionStreamApplyHeldForApprovalFailsWithTheChangeID(t *testing.T) {
	api := &siemStreamAPI{holdAll: true}
	r := newSIEMStreamResource(t, api)
	var schemaResp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	model := siemDecisionStreamModel{ID: types.StringValue("tenant-a"), TenantID: types.StringValue("tenant-a"), Enabled: types.BoolValue(false),
		Decisions: types.StringValue("non_allow"), AllowSampleRate: types.Float64Value(1)}
	if diags := plan.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.ErrorsCount() != 1 {
		t.Fatalf("a held change must fail the apply, got %v", resp.Diagnostics)
	}
	d := resp.Diagnostics.Errors()[0]
	if !strings.Contains(d.Summary(), "SIEM decision stream change awaits an admin's approval ("+heldChangeID+")") {
		t.Fatalf("the summary names the wait and the change, got %q", d.Summary())
	}
	for _, want := range []string{"did not apply", "loosens enabled", "thothctl settings changes approve " + heldChangeID, "Nothing changed"} {
		if !strings.Contains(d.Detail(), want) {
			t.Fatalf("the detail should say %q, got %q", want, d.Detail())
		}
	}
	if !resp.State.Raw.IsNull() {
		t.Fatalf("a held change sets no state, got %v", resp.State.Raw)
	}
}

// A destroy whose turning off is held warns, does not fail, and says Terraform stopped managing the stream.
func TestSIEMDecisionStreamDestroyHeldForApprovalWarnsAndStopsManaging(t *testing.T) {
	api := &siemStreamAPI{holdAll: true}
	r := newSIEMStreamResource(t, api)
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{}, resp)
	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("a held restore warns and does not fail the destroy, got %v", resp.Diagnostics)
	}
	if w := resp.Diagnostics.Warnings()[0]; !strings.Contains(w.Summary(), heldChangeID) || !strings.Contains(w.Detail(), "stopped managing") {
		t.Fatalf("the warning names the change and says Terraform stopped managing it, got %q / %q", w.Summary(), w.Detail())
	}
}
