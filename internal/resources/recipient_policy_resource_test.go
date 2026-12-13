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

type recipientPolicyAPI struct {
	mu   sync.Mutex
	puts []map[string]any
	// holdAll makes the server answer every PUT as Thoth answers an API key's loosening change: 202,
	// pending_approval, nothing stored.
	holdAll bool
}

func (a *recipientPolicyAPI) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/tenant-a/thoth/settings/recipient-policy" {
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if r.Method == http.MethodPut && a.holdAll {
			body := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			a.puts = append(a.puts, body)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "pending_approval", "change_id": heldChangeID, "kind": "recipient_policy", "approval_required": true,
				"expires_at": "2026-12-20T12:00:00Z", "content_hash": "abc",
				"loosens": []any{map[string]any{"field": "mode", "from": "enforce", "to": "observe"}, map[string]any{"field": "allowed_external_domains", "from": 0, "to": 1}},
			})
			return
		}
		current := map[string]any{"mode": "observe", "internal_domains": []any{}, "allowed_external_domains": []any{}, "allowed_destinations": []any{}, "default": true, "internal_domains_source": "sign_in_domains"}
		if r.Method == http.MethodPut {
			body := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			a.puts = append(a.puts, body)
		}
		if n := len(a.puts); n > 0 {
			last := a.puts[n-1]
			source := "sign_in_domains"
			if domains, _ := last["internal_domains"].([]any); len(domains) > 0 {
				source = "setting"
			}
			current = map[string]any{"mode": last["mode"], "internal_domains": last["internal_domains"], "allowed_external_domains": last["allowed_external_domains"], "allowed_destinations": last["allowed_destinations"], "default": false, "internal_domains_source": source}
		}
		_ = json.NewEncoder(w).Encode(current)
	})
}

func newRecipientPolicyResource(t *testing.T, api *recipientPolicyAPI) *recipientPolicyResource {
	t.Helper()
	server := httptest.NewServer(api.handler(t))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	return &recipientPolicyResource{client: c, tenantID: "tenant-a"}
}

func TestRecipientPolicyApplySendsModeAndEveryList(t *testing.T) {
	api := &recipientPolicyAPI{}
	r := newRecipientPolicyResource(t, api)
	got, err := r.apply(context.Background(), "enforce", []string{"acme.example"}, []string{"partner.example"}, []string{"patient-portal"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode.ValueString() != "enforce" || got.InternalDomainsSource.ValueString() != "setting" || len(got.AllowedExternalDomains.Elements()) != 1 {
		t.Fatalf("unexpected state %+v", got)
	}
	put := api.puts[0]
	if put["mode"] != "enforce" || len(put["internal_domains"].([]any)) != 1 || put["allowed_destinations"].([]any)[0] != "patient-portal" {
		t.Fatalf("unexpected request %+v", put)
	}
}

func TestRecipientPolicyDestroyRestoresObserveAndSignInDomains(t *testing.T) {
	api := &recipientPolicyAPI{}
	r := newRecipientPolicyResource(t, api)
	if _, err := r.apply(context.Background(), "enforce", []string{"acme.example"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("delete failed: %v", resp.Diagnostics)
	}
	last := api.puts[len(api.puts)-1]
	if last["mode"] != "observe" || len(last["internal_domains"].([]any)) != 0 || len(last["allowed_external_domains"].([]any)) != 0 {
		t.Fatalf("delete should restore the defaults, sent %+v", last)
	}
}

func recipientPolicyPlan(t *testing.T, r *recipientPolicyResource, mode string) tfsdk.Plan {
	t.Helper()
	var schemaResp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	model := flattenRecipientPolicy(map[string]any{"mode": mode, "allowed_external_domains": []any{"partner.example"}}, "tenant-a")
	if diags := plan.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	return plan
}

// A change Thoth holds for an admin's approval fails the apply with the change's id and sets no state (the next plan
// still shows the change, which is true: nothing was applied); a second apply names the same change.
func TestRecipientPolicyApplyHeldForApprovalFailsWithTheChangeID(t *testing.T) {
	api := &recipientPolicyAPI{holdAll: true}
	r := newRecipientPolicyResource(t, api)
	for attempt := 0; attempt < 2; attempt++ {
		var schemaResp resource.SchemaResponse
		r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Create(context.Background(), resource.CreateRequest{Plan: recipientPolicyPlan(t, r, "observe")}, resp)
		if resp.Diagnostics.ErrorsCount() != 1 {
			t.Fatalf("a held change must fail the apply, got %v", resp.Diagnostics)
		}
		d := resp.Diagnostics.Errors()[0]
		if !strings.Contains(d.Summary(), "Recipient policy change awaits an admin's approval") || !strings.Contains(d.Summary(), heldChangeID) {
			t.Fatalf("the summary names the wait and the change, got %q", d.Summary())
		}
		for _, want := range []string{"did not apply", "mode, allowed_external_domains", "thothctl settings changes approve " + heldChangeID, "Nothing changed", "2026-12-20T12:00:00Z"} {
			if !strings.Contains(d.Detail(), want) {
				t.Fatalf("the detail should say %q, got %q", want, d.Detail())
			}
		}
		if !resp.State.Raw.IsNull() {
			t.Fatalf("a held change sets no state, got %v", resp.State.Raw)
		}
	}
}

func TestRecipientPolicyUpdateHeldForApprovalKeepsThePriorState(t *testing.T) {
	api := &recipientPolicyAPI{holdAll: true}
	r := newRecipientPolicyResource(t, api)
	var schemaResp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &schemaResp)
	prior := tfsdk.State{Schema: schemaResp.Schema}
	model := flattenRecipientPolicy(map[string]any{"mode": "enforce"}, "tenant-a")
	if diags := prior.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	resp := &resource.UpdateResponse{State: prior}
	r.Update(context.Background(), resource.UpdateRequest{Plan: recipientPolicyPlan(t, r, "observe"), State: prior}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), heldChangeID) {
		t.Fatalf("a held update must fail with the change id, got %v", resp.Diagnostics)
	}
	var mode types.String
	resp.State.GetAttribute(context.Background(), path.Root("mode"), &mode)
	if mode.ValueString() != "enforce" {
		t.Fatalf("the state keeps what is in force (enforce), got %q", mode.ValueString())
	}
}

func TestRecipientPolicyDestroyHeldForApprovalWarnsAndStopsManaging(t *testing.T) {
	api := &recipientPolicyAPI{holdAll: true}
	r := newRecipientPolicyResource(t, api)
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{}, resp)
	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("a held restore warns and does not fail the destroy, got %v", resp.Diagnostics)
	}
	if w := resp.Diagnostics.Warnings()[0]; !strings.Contains(w.Summary(), heldChangeID) || !strings.Contains(w.Detail(), "stopped managing") {
		t.Fatalf("the warning names the change and says Terraform stopped managing it, got %q / %q", w.Summary(), w.Detail())
	}
}

func TestRecipientPolicyReadsTheDefaultsWhenUnset(t *testing.T) {
	got := flattenRecipientPolicy(map[string]any{}, "tenant-a")
	if got.Mode.ValueString() != "observe" || got.InternalDomainsSource.ValueString() != "sign_in_domains" || len(got.InternalDomains.Elements()) != 0 {
		t.Fatalf("unexpected defaults %+v", got)
	}
}
