package resources

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/tfhelpers"
)

const orgEnforcementTestPath = "/tenant-a/thoth/org-enforcement"

type fakeOrgException struct {
	ExceptionID string `json:"exception_id"`
	AgentID     string `json:"agent_id"`
	Setting     string `json:"setting"`
	Reason      string `json:"reason"`
	ExpiresAt   string `json:"expires_at"`
	Status      string `json:"status"`
	ApprovedBy  string `json:"approved_by"`
	ApprovedAt  string `json:"approved_at"`
	Expired     bool   `json:"expired"`
}

// orgEnforcementAPI answers as govapi's org_enforcement.go does, including the ratchet: a request made with an API
// key (person == false) is refused when it would lower the floor, remove the layer, or add or lengthen an exception,
// with the same status codes and error codes; a signed-in admin is refused without a recent second factor.
type orgEnforcementAPI struct {
	mu         sync.Mutex
	person     bool
	mfa        bool
	floor      string
	configured bool
	revision   int64
	exceptions []fakeOrgException
	puts       []map[string]any
	deletes    int
	refused    int
	noops      int
	conflict   bool
}

func (a *orgEnforcementAPI) body() map[string]any {
	exceptions := a.exceptions
	if exceptions == nil {
		exceptions = []fakeOrgException{}
	}
	return map[string]any{
		"tenant_id": "tenant-a", "floor_mode": a.floor, "exceptions": exceptions, "revision": a.revision,
		"updated_at": "2026-12-06T10:00:00Z", "updated_by": "ci", "configured": a.configured,
	}
}

func (a *orgEnforcementAPI) refuse(w http.ResponseWriter, loosens bool) bool {
	if !loosens || (a.person && a.mfa) {
		return false
	}
	a.refused++
	w.WriteHeader(http.StatusForbidden)
	if !a.person {
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "org_floor_loosening_needs_person", "layer": "org", "setting": "enforcement_mode",
			"message": "Only a signed-in org admin with a recent second factor can lower the floor or add or lengthen an exception."})
		return true
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"error": "mfa_required", "message": "step-up authentication is required"})
	return true
}

func (a *orgEnforcementAPI) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if r.URL.Path != orgEnforcementTestPath {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(a.body())
		case http.MethodPut:
			var req struct {
				FloorMode  string `json:"floor_mode"`
				Exceptions []struct {
					AgentID   string `json:"agent_id"`
					Reason    string `json:"reason"`
					ExpiresAt string `json:"expires_at"`
				} `json:"exceptions"`
			}
			raw := map[string]any{}
			data, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(data, &raw)
			_ = json.Unmarshal(data, &req)
			a.puts = append(a.puts, raw)
			if a.conflict {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "org_enforcement_conflict", "message": "The floor changed while you were editing it. Read it again and retry."})
				return
			}
			next := ""
			if strings.ToLower(strings.TrimSpace(req.FloorMode)) == "enforce" {
				next = "enforce"
			}
			if next == "" && len(req.Exceptions) > 0 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_org_enforcement", "message": "exceptions only apply under an enforce floor; set floor_mode to enforce"})
				return
			}
			loosens := a.floor == "enforce" && next == ""
			existing := map[string]fakeOrgException{}
			for _, e := range a.exceptions {
				existing[e.AgentID] = e
			}
			var nextExceptions []fakeOrgException
			changed := a.floor != next
			seen := map[string]bool{}
			for _, e := range req.Exceptions {
				seen[e.AgentID] = true
				prior, had := existing[e.AgentID]
				expires, _ := time.Parse(time.RFC3339Nano, e.ExpiresAt)
				priorExpires, _ := time.Parse(time.RFC3339Nano, prior.ExpiresAt)
				switch {
				case !had:
					loosens, changed = true, true
					nextExceptions = append(nextExceptions, fakeOrgException{ExceptionID: "new", AgentID: e.AgentID, Setting: "enforcement_mode", Reason: e.Reason,
						ExpiresAt: e.ExpiresAt, Status: "approved", ApprovedBy: "someone"})
				case expires.After(priorExpires):
					loosens, changed = true, true
					nextExceptions = append(nextExceptions, prior)
				default:
					if !expires.Equal(priorExpires) {
						changed = true
					}
					prior.ExpiresAt, prior.Reason = e.ExpiresAt, e.Reason
					nextExceptions = append(nextExceptions, prior)
				}
			}
			for id := range existing {
				if !seen[id] {
					changed = true
				}
			}
			if a.refuse(w, loosens) {
				return
			}
			if !changed {
				a.noops++
				_ = json.NewEncoder(w).Encode(a.body())
				return
			}
			a.floor, a.exceptions, a.configured, a.revision = next, nextExceptions, true, a.revision+1
			_ = json.NewEncoder(w).Encode(a.body())
		case http.MethodDelete:
			a.deletes++
			if !a.configured {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if a.refuse(w, a.floor == "enforce") {
				return
			}
			a.floor, a.exceptions, a.configured, a.revision = "", nil, false, 0
			_ = json.NewEncoder(w).Encode(a.body())
		default:
			t.Errorf("unexpected method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}

func newOrgFloorResource(t *testing.T, api *orgEnforcementAPI, person bool) *orgFloorResource {
	t.Helper()
	api.person = person
	server := httptest.NewServer(api.handler(t))
	t.Cleanup(server.Close)
	cfg := client.Config{BaseURL: server.URL, TenantID: "tenant-a", RetryMaxAttempts: 1, RetryMaxDelay: time.Millisecond}
	if person {
		cfg.AuthToken = "admin-token"
	} else {
		cfg.APIKey = "test-key"
	}
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &orgFloorResource{client: c, tenantID: "tenant-a"}
}

func futureTime(d time.Duration) string {
	return time.Now().UTC().Add(d).Truncate(time.Millisecond).Format(time.RFC3339Nano)
}

func TestOrgFloorKeyRaisesTheFloorWithoutLoosening(t *testing.T) {
	api := &orgEnforcementAPI{}
	r := newOrgFloorResource(t, api, false)
	got, err := r.apply(context.Background(), "enforce")
	if err != nil {
		t.Fatal(err)
	}
	if len(api.puts) != 1 || api.puts[0]["floor_mode"] != "enforce" {
		t.Fatalf("puts %+v", api.puts)
	}
	if got.FloorMode.ValueString() != "enforce" || got.Revision.ValueInt64() != 1 || got.ID.ValueString() != "tenant-a" ||
		got.TenantID.ValueString() != "tenant-a" || got.LiveExceptionCount.ValueInt64() != 0 {
		t.Fatalf("state %+v", got)
	}
	if api.refused != 0 {
		t.Fatalf("a tightening was refused %d times", api.refused)
	}
}

func TestOrgFloorWritesNothingWhenTheFloorAlreadyMatches(t *testing.T) {
	// Enforce already set: no PUT, so no audit entry. Open already: the same.
	for _, tc := range []struct {
		name  string
		api   *orgEnforcementAPI
		want  string
		floor string
	}{
		{"enforce matches enforce", &orgEnforcementAPI{floor: "enforce", configured: true, revision: 4}, "enforce", "enforce"},
		{"no layer matches observe", &orgEnforcementAPI{}, "observe", "observe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newOrgFloorResource(t, tc.api, false)
			got, err := r.apply(context.Background(), tc.want)
			if err != nil {
				t.Fatal(err)
			}
			if len(tc.api.puts) != 0 || tc.api.deletes != 0 {
				t.Fatalf("a plan that matches wrote: puts %+v deletes %d", tc.api.puts, tc.api.deletes)
			}
			if got.FloorMode.ValueString() != tc.floor {
				t.Fatalf("state %+v", got)
			}
		})
	}
}

func TestOrgFloorKeepsExceptionsWhenItWritesTheFloor(t *testing.T) {
	// An exception beside an open floor is not a state Thoth's own writes produce, but a key must not drop one it did
	// not make: the write sends it back with the expiry it has, which Thoth reads as unchanged and not a loosening.
	expires := futureTime(48 * time.Hour)
	api := &orgEnforcementAPI{configured: true, revision: 7, exceptions: []fakeOrgException{
		{ExceptionID: "exc-1", AgentID: "billing-agent", Setting: "enforcement_mode", Reason: "migration", ExpiresAt: expires, Status: "approved", ApprovedBy: "alice"},
	}}
	r := newOrgFloorResource(t, api, false)
	got, err := r.apply(context.Background(), "enforce")
	if err != nil {
		t.Fatalf("a key resending an exception unchanged was refused: %v", err)
	}
	sent, _ := api.puts[0]["exceptions"].([]any)
	if len(sent) != 1 {
		t.Fatalf("exceptions sent %+v", api.puts[0])
	}
	first := sent[0].(map[string]any)
	if first["agent_id"] != "billing-agent" || first["expires_at"] != expires || first["reason"] != "migration" {
		t.Fatalf("exception sent changed: %+v", first)
	}
	if len(api.exceptions) != 1 || api.exceptions[0].ExceptionID != "exc-1" || api.exceptions[0].ApprovedBy != "alice" {
		t.Fatalf("the saved exception changed: %+v", api.exceptions)
	}
	if got.LiveExceptionCount.ValueInt64() != 1 || len(got.Exceptions.Elements()) != 1 {
		t.Fatalf("state %+v", got)
	}
	// The write names the revision it read and asks Thoth to keep the exceptions as saved.
	if api.puts[0]["expected_revision"] != float64(7) || api.puts[0]["floor_only"] != true {
		t.Fatalf("a raise must send expected_revision 7 and floor_only: %+v", api.puts[0])
	}
}

func TestOrgFloorKeyCannotLowerTheFloorAndSaysWhatToDo(t *testing.T) {
	api := &orgEnforcementAPI{floor: "enforce", configured: true, revision: 3, exceptions: []fakeOrgException{
		{ExceptionID: "exc-1", AgentID: "a", Reason: "r", ExpiresAt: futureTime(time.Hour), Status: "approved"},
	}}
	r := newOrgFloorResource(t, api, false)
	_, err := r.apply(context.Background(), "observe")
	if err == nil {
		t.Fatal("a key lowered the floor")
	}
	if api.floor != "enforce" || len(api.exceptions) != 1 || api.revision != 3 {
		t.Fatalf("the refused change was applied: floor %q exceptions %+v revision %d", api.floor, api.exceptions, api.revision)
	}
	hint := r.hint(err)
	for _, want := range []string{"org_floor_loosening_needs_person", "Nothing was changed", "can only tighten", "use_thothctl_session = true",
		"thothctl auth step-up --tenant-id tenant-a", "thothctl org floor remove"} {
		if !strings.Contains(hint, want) {
			t.Errorf("the explanation lacks %q:\n%s", want, hint)
		}
	}
}

func TestOrgFloorSignedInAdminLowersTheFloorAndItsExceptionsGo(t *testing.T) {
	api := &orgEnforcementAPI{floor: "enforce", configured: true, revision: 3, mfa: true, exceptions: []fakeOrgException{
		{ExceptionID: "exc-1", AgentID: "a", Reason: "r", ExpiresAt: futureTime(time.Hour), Status: "approved"},
	}}
	r := newOrgFloorResource(t, api, true)
	got, err := r.apply(context.Background(), "observe")
	if err != nil {
		t.Fatal(err)
	}
	if got.FloorMode.ValueString() != "observe" || len(got.Exceptions.Elements()) != 0 || api.floor != "" || len(api.exceptions) != 0 {
		t.Fatalf("state %+v api %+v", got, api)
	}
	sent, _ := api.puts[0]["exceptions"].([]any)
	if len(sent) != 0 {
		t.Fatalf("a lowering sent exceptions: %+v", api.puts[0])
	}
	// A lowering names the revision it read, and never floor_only: Thoth would keep the saved exceptions and refuse.
	if _, sentFloorOnly := api.puts[0]["floor_only"]; sentFloorOnly || api.puts[0]["expected_revision"] != float64(3) {
		t.Fatalf("a lowering must send expected_revision 3 and no floor_only: %+v", api.puts[0])
	}
}

func TestOrgFloorSignedInAdminDestroyRemovesTheLayer(t *testing.T) {
	api := &orgEnforcementAPI{floor: "enforce", configured: true, revision: 3, mfa: true}
	r := newOrgFloorResource(t, api, true)
	resp := resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if api.configured || api.floor != "" {
		t.Fatalf("the layer is still there: %+v", api)
	}
}

func TestOrgFloorPersonWithoutASecondFactorIsToldHowToStepUp(t *testing.T) {
	api := &orgEnforcementAPI{floor: "enforce", configured: true, revision: 3}
	r := newOrgFloorResource(t, api, true)
	_, err := r.apply(context.Background(), "observe")
	if err == nil {
		t.Fatal("lowered without a second factor")
	}
	hint := r.hint(err)
	if !strings.Contains(hint, "thothctl auth step-up --tenant-id tenant-a") || !strings.Contains(hint, "Nothing was changed") || !strings.Contains(hint, "15 minutes") {
		t.Fatalf("hint %s", hint)
	}
	if api.floor != "enforce" {
		t.Fatalf("floor %q", api.floor)
	}
}

func TestOrgFloorDestroyNeverLowersTheFloorForAKey(t *testing.T) {
	api := &orgEnforcementAPI{floor: "enforce", configured: true, revision: 3}
	r := newOrgFloorResource(t, api, false)
	resp := resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{}, &resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("a key's destroy of an enforce floor did not fail")
	}
	detail := resp.Diagnostics.Errors()[0].Detail()
	for _, want := range []string{"Nothing was changed", "The floor was not lowered", "still in Terraform state"} {
		if !strings.Contains(detail, want) {
			t.Errorf("the destroy error lacks %q:\n%s", want, detail)
		}
	}
	if api.floor != "enforce" || !api.configured || api.revision != 3 {
		t.Fatalf("the floor changed: %+v", api)
	}
	if api.refused != 1 {
		t.Fatalf("the refusal was not made by Thoth (so not audited by it): refused %d", api.refused)
	}
}

func TestOrgFloorDestroyByAKeyIsFineWhenThereIsNoFloor(t *testing.T) {
	for _, api := range []*orgEnforcementAPI{{}, {configured: true, revision: 2}} {
		r := newOrgFloorResource(t, api, false)
		resp := resource.DeleteResponse{}
		r.Delete(context.Background(), resource.DeleteRequest{}, &resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("removing a layer that holds no floor failed: %v", resp.Diagnostics)
		}
	}
}

func TestOrgFloorReadShowsAnOpenWorkspaceAsObserveAndKeepsTheResource(t *testing.T) {
	api := &orgEnforcementAPI{}
	r := newOrgFloorResource(t, api, false)
	resp := resource.ReadResponse{State: tfsdk.State{Schema: orgFloorSchema(t, r), Raw: tftypes.NewValue(orgFloorSchema(t, r).Type().TerraformType(context.Background()), nil)}}
	r.Read(context.Background(), resource.ReadRequest{}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if resp.State.Raw.IsNull() {
		t.Fatal("an open workspace removed the resource from state")
	}
	var got orgFloorModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &got)...)
	if got.FloorMode.ValueString() != "observe" || got.Revision.ValueInt64() != 0 {
		t.Fatalf("state %+v", got)
	}
}

func TestOrgFloorReadCountsOnlyLiveExceptionsAndSortsThem(t *testing.T) {
	api := &orgEnforcementAPI{floor: "enforce", configured: true, revision: 5, exceptions: []fakeOrgException{
		{ExceptionID: "z", AgentID: "zeta", Reason: "later", ExpiresAt: futureTime(time.Hour), Status: "approved", ApprovedBy: "alice"},
		{ExceptionID: "a", AgentID: "alpha", Reason: "gone", ExpiresAt: "2026-01-01T00:00:00Z", Status: "expired", Expired: true},
		{ExceptionID: "p", AgentID: "mid", Reason: "waiting", ExpiresAt: futureTime(time.Hour), Status: "pending"},
	}}
	r := newOrgFloorResource(t, api, false)
	out, err := r.client.GetOrgEnforcement(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got, diags := r.flatten(out)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if got.LiveExceptionCount.ValueInt64() != 1 {
		t.Fatalf("live exceptions %d, want 1 (pending and expired do not apply)", got.LiveExceptionCount.ValueInt64())
	}
	var agents []string
	for _, el := range got.Exceptions.Elements() {
		agents = append(agents, el.(types.Object).Attributes()["agent_id"].(types.String).ValueString())
	}
	if strings.Join(agents, ",") != "alpha,mid,zeta" {
		t.Fatalf("order %v", agents)
	}
}

func TestOrgFloorConflictAndUnavailableAreExplained(t *testing.T) {
	api := &orgEnforcementAPI{conflict: true}
	r := newOrgFloorResource(t, api, false)
	_, err := r.apply(context.Background(), "enforce")
	if err == nil {
		t.Fatal("a conflict was swallowed")
	}
	if hint := r.hint(err); !strings.Contains(hint, "Plan again and apply") || !strings.Contains(hint, "Nothing was changed") {
		t.Fatalf("hint %s", hint)
	}
}

func orgFloorSchema(t *testing.T, r *orgFloorResource) schema.Schema {
	t.Helper()
	resp := resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, &resp)
	return resp.Schema
}

// ── ModifyPlan ────────────────────────────────────────────────────────────────

func orgEnforcementObjectType() attr.Type {
	return types.ObjectType{AttrTypes: tfhelpers.OrgEnforcementExceptionAttrTypes()}
}

func orgFloorModelFor(floor string) orgFloorModel {
	return orgFloorModel{
		ID: types.StringValue("tenant-a"), TenantID: types.StringValue("tenant-a"), FloorMode: types.StringValue(floor),
		Revision: types.Int64Value(2), UpdatedAt: types.StringValue("2026-12-06T10:00:00Z"), UpdatedBy: types.StringValue("ci"),
		LiveExceptionCount: types.Int64Value(0), Exceptions: types.ListValueMust(orgEnforcementObjectType(), []attr.Value{}),
	}
}

func modifyPlan(t *testing.T, r *orgFloorResource, state, plan *orgFloorModel) resource.ModifyPlanResponse {
	t.Helper()
	ctx := context.Background()
	sch := orgFloorSchema(t, r)
	null := tftypes.NewValue(sch.Type().TerraformType(ctx), nil)
	req := resource.ModifyPlanRequest{State: tfsdk.State{Schema: sch, Raw: null}, Plan: tfsdk.Plan{Schema: sch, Raw: null}}
	if state != nil {
		if d := req.State.Set(ctx, state); d.HasError() {
			t.Fatal(d)
		}
	}
	if plan != nil {
		if d := req.Plan.Set(ctx, plan); d.HasError() {
			t.Fatal(d)
		}
	}
	resp := resource.ModifyPlanResponse{Plan: req.Plan}
	r.ModifyPlan(ctx, req, &resp)
	return resp
}

func TestOrgFloorPlanRefusesAKeyLoweringTheFloorBeforeAnythingChanges(t *testing.T) {
	r := newOrgFloorResource(t, &orgEnforcementAPI{}, false)
	state, plan := orgFloorModelFor("enforce"), orgFloorModelFor("observe")
	resp := modifyPlan(t, r, &state, &plan)
	if !resp.Diagnostics.HasError() {
		t.Fatal("a plan that a key cannot apply was accepted")
	}
	detail := resp.Diagnostics.Errors()[0].Detail()
	for _, want := range []string{"can only tighten", "use_thothctl_session = true", "thothctl auth step-up --tenant-id tenant-a", "thothctl org floor remove", "every exception"} {
		if !strings.Contains(detail, want) {
			t.Errorf("plan error lacks %q:\n%s", want, detail)
		}
	}
}

func TestOrgFloorPlanWarnsAPersonAndAcceptsATightening(t *testing.T) {
	person := newOrgFloorResource(t, &orgEnforcementAPI{}, true)
	state, plan := orgFloorModelFor("enforce"), orgFloorModelFor("observe")
	resp := modifyPlan(t, person, &state, &plan)
	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("a signed-in admin's lowering should warn once and not fail: %v", resp.Diagnostics)
	}
	key := newOrgFloorResource(t, &orgEnforcementAPI{}, false)
	open, enforce := orgFloorModelFor("observe"), orgFloorModelFor("enforce")
	if resp := modifyPlan(t, key, &open, &enforce); resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 0 {
		t.Fatalf("a key raising the floor produced diagnostics: %v", resp.Diagnostics)
	}
	same := orgFloorModelFor("enforce")
	if resp := modifyPlan(t, key, &same, &same); resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 0 {
		t.Fatalf("an unchanged floor produced diagnostics: %v", resp.Diagnostics)
	}
}

func TestOrgFloorPlanForDestroyWarnsAKeyAndNeverFailsThePlan(t *testing.T) {
	key := newOrgFloorResource(t, &orgEnforcementAPI{}, false)
	state := orgFloorModelFor("enforce")
	resp := modifyPlan(t, key, &state, nil)
	if resp.Diagnostics.HasError() {
		t.Fatalf("a destroy plan failed instead of warning: %v", resp.Diagnostics)
	}
	if resp.Diagnostics.WarningsCount() != 1 || !strings.Contains(resp.Diagnostics.Warnings()[0].Detail(), "the floor will stay in place") ||
		!strings.Contains(resp.Diagnostics.Warnings()[0].Detail(), "terraform state rm") {
		t.Fatalf("destroy warning %v", resp.Diagnostics)
	}
	person := newOrgFloorResource(t, &orgEnforcementAPI{}, true)
	if resp := modifyPlan(t, person, &state, nil); resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 0 {
		t.Fatalf("a signed-in admin's destroy plan produced diagnostics: %v", resp.Diagnostics)
	}
	open := orgFloorModelFor("observe")
	if resp := modifyPlan(t, key, &open, nil); resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 0 {
		t.Fatalf("destroying an open floor warned: %v", resp.Diagnostics)
	}
}

func TestOrgFloorSchemaTakesTheFloorOnlyAndHasNoWritableException(t *testing.T) {
	r := &orgFloorResource{}
	sch := orgFloorSchema(t, r)
	for name, a := range sch.GetAttributes() {
		if name == "floor_mode" {
			if !a.IsRequired() {
				t.Errorf("floor_mode must be required")
			}
			continue
		}
		if a.IsRequired() || a.IsOptional() {
			t.Errorf("attribute %q can be set: this stage's resource sets the floor only, and a key run cannot declare an exception", name)
		}
	}
}
