package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/tfhelpers"
)

type fakeAmountLimit struct {
	ToolName string  `json:"tool_name"`
	Argument string  `json:"argument"`
	Max      float64 `json:"max"`
}

type fakeLimitException struct {
	ExceptionID string   `json:"exception_id"`
	AgentID     string   `json:"agent_id"`
	Limit       string   `json:"limit"`
	Max         *float64 `json:"max,omitempty"`
	Reason      string   `json:"reason"`
	ExpiresAt   string   `json:"expires_at"`
	Status      string   `json:"status"`
	ApprovedBy  string   `json:"approved_by"`
	ApprovedAt  string   `json:"approved_at"`
}

// fakeOrgLimits answers as govapi's org_limits.go does for the requests this resource sends: it needs every list, honours
// limits_only and expected_revision, and refuses a loosening from an API key.
type fakeOrgLimits struct {
	mu         sync.Mutex
	person     bool
	tools      []string
	classes    []string
	amounts    []fakeAmountLimit
	exceptions []fakeLimitException
	configured bool
	revision   int64
	puts       []map[string]any
	deletes    []string
	// answer replaces the reply to a write with an error code and a status.
	answer       string
	answerStatus int
}

func (a *fakeOrgLimits) reply(w http.ResponseWriter) {
	body := map[string]any{
		"tenant_id": "tenant-a", "blocked_tools": a.tools, "blocked_classes": a.classes, "amount_limits": a.amounts, "exceptions": a.exceptions,
		"revision": a.revision, "updated_at": "2026-12-26T10:00:00Z", "updated_by": "ci", "configured": a.configured,
	}
	_ = json.NewEncoder(w).Encode(body)
}

func refuseLimits(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": code, "layer": "org", "setting": "org_limits", "message": "refused: " + code})
}

func holds(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func (a *fakeOrgLimits) loosenedBy(tools, classes []string, amounts []fakeAmountLimit) bool {
	for _, tool := range a.tools {
		if !holds(tools, tool) {
			return true
		}
	}
	for _, class := range a.classes {
		if !holds(classes, class) {
			return true
		}
	}
	for _, was := range a.amounts {
		kept := false
		for _, is := range amounts {
			kept = kept || is.ToolName == was.ToolName && is.Argument == was.Argument && is.Max <= was.Max
		}
		if !kept {
			return true
		}
	}
	return false
}

func (a *fakeOrgLimits) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if r.URL.Path != "/tenant-a/thoth/org-limits" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet && a.answer != "" {
			refuseLimits(w, a.answerStatus, a.answer)
			return
		}
		switch r.Method {
		case http.MethodGet:
			a.reply(w)
		case http.MethodPut:
			raw := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&raw)
			a.puts = append(a.puts, raw)
			var req struct {
				Tools    *[]string          `json:"blocked_tools"`
				Classes  *[]string          `json:"blocked_classes"`
				Amounts  *[]fakeAmountLimit `json:"amount_limits"`
				Only     bool               `json:"limits_only"`
				Expected *int64             `json:"expected_revision"`
			}
			data, _ := json.Marshal(raw)
			if err := json.Unmarshal(data, &req); err != nil || req.Tools == nil || req.Classes == nil || req.Amounts == nil || !req.Only {
				refuseLimits(w, http.StatusBadRequest, "invalid_org_limits")
				return
			}
			if req.Expected == nil || *req.Expected != a.revision {
				refuseLimits(w, http.StatusConflict, "org_limits_conflict")
				return
			}
			if !a.person && a.loosenedBy(*req.Tools, *req.Classes, *req.Amounts) {
				refuseLimits(w, http.StatusForbidden, "org_limits_loosening_needs_person")
				return
			}
			a.tools, a.classes, a.amounts, a.configured, a.revision = *req.Tools, *req.Classes, *req.Amounts, true, a.revision+1
			a.reply(w)
		case http.MethodDelete:
			a.deletes = append(a.deletes, r.URL.RawQuery)
			if !a.configured {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if expected := r.URL.Query().Get("expected_revision"); expected != strconv.FormatInt(a.revision, 10) {
				refuseLimits(w, http.StatusConflict, "org_limits_conflict")
				return
			}
			if !a.person && a.loosenedBy(nil, nil, nil) {
				refuseLimits(w, http.StatusForbidden, "org_limits_loosening_needs_person")
				return
			}
			a.tools, a.classes, a.amounts, a.exceptions, a.configured, a.revision = nil, nil, nil, nil, false, 0
			a.reply(w)
		}
	})
}

func savedOrgLimits() *fakeOrgLimits {
	max := 5000.0
	return &fakeOrgLimits{
		tools: []string{"delete_database"}, classes: []string{"credential_access"}, amounts: []fakeAmountLimit{{"wire_transfer", "amount", 1000}},
		exceptions: []fakeLimitException{
			{ExceptionID: "z", AgentID: "zeta", Limit: "tool:delete_database", Reason: "migration", ExpiresAt: "2099-01-01T00:00:00Z", Status: "approved", ApprovedBy: "alice"},
			{ExceptionID: "a", AgentID: "alpha", Limit: "amount:wire_transfer:amount", Max: &max, Reason: "payroll", ExpiresAt: "2026-01-01T00:00:00Z", Status: "expired", ApprovedBy: "alice"},
		},
		configured: true, revision: 7,
	}
}

func orgLimitsResourceFor(t *testing.T, api *fakeOrgLimits, person bool) *orgLimitsResource {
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
	return &orgLimitsResource{client: c, tenantID: "tenant-a"}
}

func orgLimitsSchema(t *testing.T) schema.Schema {
	t.Helper()
	resp := resource.SchemaResponse{}
	(&orgLimitsResource{}).Schema(context.Background(), resource.SchemaRequest{}, &resp)
	return resp.Schema
}

func stringSet(items ...string) types.Set {
	values := []attr.Value{}
	for _, item := range items {
		values = append(values, types.StringValue(item))
	}
	return types.SetValueMust(types.StringType, values)
}

func amountSet(items ...fakeAmountLimit) types.Set {
	values := []attr.Value{}
	for _, item := range items {
		values = append(values, types.ObjectValueMust(tfhelpers.OrgAmountLimitAttrTypes(), map[string]attr.Value{
			"tool_name": types.StringValue(item.ToolName), "argument": types.StringValue(item.Argument), "max": types.Float64Value(item.Max),
		}))
	}
	return types.SetValueMust(types.ObjectType{AttrTypes: tfhelpers.OrgAmountLimitAttrTypes()}, values)
}

func limitsModel(tools, classes types.Set, amounts types.Set) orgLimitsModel {
	return orgLimitsModel{
		ID: types.StringValue("tenant-a"), TenantID: types.StringValue("tenant-a"), BlockedTools: tools, BlockedClasses: classes, AmountLimits: amounts,
		Revision: types.Int64Value(7), UpdatedAt: types.StringValue(""), UpdatedBy: types.StringValue(""), LiveExceptionCount: types.Int64Value(0),
		Exceptions: types.ListValueMust(types.ObjectType{AttrTypes: tfhelpers.OrgLimitExceptionAttrTypes()}, []attr.Value{}),
	}
}

func savedLimitsModel() orgLimitsModel {
	return limitsModel(stringSet("delete_database"), stringSet("credential_access"), amountSet(fakeAmountLimit{"wire_transfer", "amount", 1000}))
}

func limitsPlan(t *testing.T, m *orgLimitsModel) tfsdk.Plan {
	t.Helper()
	sch := orgLimitsSchema(t)
	plan := tfsdk.Plan{Schema: sch, Raw: tftypes.NewValue(sch.Type().TerraformType(context.Background()), nil)}
	if m != nil {
		if d := plan.Set(context.Background(), m); d.HasError() {
			t.Fatal(d)
		}
	}
	return plan
}

func limitsState(t *testing.T, m *orgLimitsModel) tfsdk.State {
	t.Helper()
	plan := limitsPlan(t, m)
	return tfsdk.State{Schema: plan.Schema, Raw: plan.Raw}
}

func createLimits(t *testing.T, r *orgLimitsResource, plan orgLimitsModel) resource.CreateResponse {
	t.Helper()
	resp := resource.CreateResponse{State: limitsState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: limitsPlan(t, &plan)}, &resp)
	return resp
}

func updateLimits(t *testing.T, r *orgLimitsResource, plan orgLimitsModel) resource.UpdateResponse {
	t.Helper()
	state := savedLimitsModel()
	resp := resource.UpdateResponse{State: limitsState(t, &state)}
	r.Update(context.Background(), resource.UpdateRequest{State: limitsState(t, &state), Plan: limitsPlan(t, &plan)}, &resp)
	return resp
}

func modifyLimitsPlan(t *testing.T, r *orgLimitsResource, state, plan *orgLimitsModel) resource.ModifyPlanResponse {
	t.Helper()
	req := resource.ModifyPlanRequest{State: limitsState(t, state), Plan: limitsPlan(t, plan)}
	resp := resource.ModifyPlanResponse{Plan: req.Plan}
	r.ModifyPlan(context.Background(), req, &resp)
	return resp
}

func limitsOf(t *testing.T, state tfsdk.State) orgLimitsModel {
	t.Helper()
	var got orgLimitsModel
	if d := state.Get(context.Background(), &got); d.HasError() {
		t.Fatal(d)
	}
	return got
}

func TestOrgLimitsKeySetsTheFirstLimits(t *testing.T) {
	api := &fakeOrgLimits{}
	plan := savedLimitsModel()
	resp := createLimits(t, orgLimitsResourceFor(t, api, false), plan)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	want := map[string]any{
		"blocked_tools": []any{"delete_database"}, "blocked_classes": []any{"credential_access"},
		"amount_limits": []any{map[string]any{"tool_name": "wire_transfer", "argument": "amount", "max": 1000.0}},
		"limits_only":   true, "expected_revision": 0.0,
	}
	if len(api.puts) != 1 || !reflect.DeepEqual(api.puts[0], want) {
		t.Fatalf("sent %v\nwant %v", api.puts, want)
	}
	got := limitsOf(t, resp.State)
	if !got.BlockedTools.Equal(plan.BlockedTools) || !got.BlockedClasses.Equal(plan.BlockedClasses) || !got.AmountLimits.Equal(plan.AmountLimits) ||
		got.Revision.ValueInt64() != 1 || got.ID.ValueString() != "tenant-a" {
		t.Fatalf("state %+v", got)
	}
}

func TestOrgLimitsCreateRefusesToReplaceLimitsItWouldLoosen(t *testing.T) {
	// The plan of a create shows no removal, so a signed-in admin must not lose a limit that way.
	api := savedOrgLimits()
	resp := createLimits(t, orgLimitsResourceFor(t, api, true), limitsModel(stringSet("other_tool"), stringSet(), amountSet()))
	if !resp.Diagnostics.HasError() || len(api.puts) != 0 {
		t.Fatalf("diagnostics %v, sent %v", resp.Diagnostics, api.puts)
	}
	detail := resp.Diagnostics.Errors()[0].Detail()
	for _, want := range []string{"terraform import", "tenant-a", "tool:delete_database", "class:credential_access", "amount:wire_transfer:amount", "Nothing was changed"} {
		if !strings.Contains(detail, want) {
			t.Errorf("the error lacks %q:\n%s", want, detail)
		}
	}
}

func TestOrgLimitsCreateAddsToTheLimitsThatExist(t *testing.T) {
	api := savedOrgLimits()
	plan := savedLimitsModel()
	plan.BlockedTools = stringSet("delete_database", "drop_table")
	if resp := createLimits(t, orgLimitsResourceFor(t, api, false), plan); resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if len(api.puts) != 1 || api.puts[0]["expected_revision"] != 7.0 || len(api.tools) != 2 {
		t.Fatalf("sent %v", api.puts)
	}
}

func TestOrgLimitsWriteNothingWhenTheyAlreadyMatch(t *testing.T) {
	api := savedOrgLimits()
	resp := updateLimits(t, orgLimitsResourceFor(t, api, false), savedLimitsModel())
	if resp.Diagnostics.HasError() || len(api.puts) != 0 {
		t.Fatalf("diagnostics %v, sent %v", resp.Diagnostics, api.puts)
	}
	if got := limitsOf(t, resp.State); got.Revision.ValueInt64() != 7 || len(got.Exceptions.Elements()) != 2 {
		t.Fatalf("state %+v", got)
	}
}

func TestOrgLimitsASignedInAdminEmptiesThem(t *testing.T) {
	api := savedOrgLimits()
	resp := updateLimits(t, orgLimitsResourceFor(t, api, true), limitsModel(stringSet(), stringSet(), amountSet()))
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if len(api.tools)+len(api.classes)+len(api.amounts) != 0 || api.revision != 8 {
		t.Fatalf("limits %+v", api)
	}
}

func TestOrgLimitsUpdateIsRefusedWhenTheyChangedSinceThePlan(t *testing.T) {
	// Another admin's new limit is not in this plan, so a signed-in run would remove it without having shown that.
	api := savedOrgLimits()
	api.tools, api.revision = append(api.tools, "drop_table"), 8
	plan := savedLimitsModel()
	plan.BlockedClasses = stringSet("credential_access", "delete")
	resp := updateLimits(t, orgLimitsResourceFor(t, api, true), plan)
	if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "Plan again and apply") || len(api.tools) != 2 {
		t.Fatalf("diagnostics %v, tools %v", resp.Diagnostics, api.tools)
	}
}

func TestOrgLimitsReadShowsLimitsAndExceptions(t *testing.T) {
	r := orgLimitsResourceFor(t, savedOrgLimits(), false)
	resp := resource.ReadResponse{State: limitsState(t, nil)}
	r.Read(context.Background(), resource.ReadRequest{}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	got, want := limitsOf(t, resp.State), savedLimitsModel()
	if !got.BlockedTools.Equal(want.BlockedTools) || !got.BlockedClasses.Equal(want.BlockedClasses) || !got.AmountLimits.Equal(want.AmountLimits) {
		t.Fatalf("limits %+v", got)
	}
	if got.LiveExceptionCount.ValueInt64() != 1 {
		t.Fatalf("live exceptions %d, want 1: the expired one does not apply", got.LiveExceptionCount.ValueInt64())
	}
	first := got.Exceptions.Elements()[0].(types.Object).Attributes()
	last := got.Exceptions.Elements()[1].(types.Object).Attributes()
	if first["agent_id"].(types.String).ValueString() != "alpha" || first["max"].(types.Float64).ValueFloat64() != 5000 || first["status"].(types.String).ValueString() != "expired" {
		t.Fatalf("first exception %v", first)
	}
	if last["agent_id"].(types.String).ValueString() != "zeta" || !last["max"].(types.Float64).IsNull() {
		t.Fatalf("last exception %v", last)
	}
}

func TestOrgLimitsReadKeepsAWorkspaceWithoutLimitsInState(t *testing.T) {
	r := orgLimitsResourceFor(t, &fakeOrgLimits{}, false)
	resp := resource.ReadResponse{State: limitsState(t, nil)}
	r.Read(context.Background(), resource.ReadRequest{}, &resp)
	if resp.Diagnostics.HasError() || resp.State.Raw.IsNull() {
		t.Fatalf("diagnostics %v, state %v", resp.Diagnostics, resp.State.Raw)
	}
	if got := limitsOf(t, resp.State); len(got.BlockedTools.Elements()) != 0 || got.BlockedTools.IsNull() || got.AmountLimits.IsNull() {
		t.Fatalf("state %+v", got)
	}
}

func TestOrgLimitsPlanRefusesAKeyThatLoosens(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*orgLimitsModel)
		says   string
	}{
		"a tool removed":  {func(m *orgLimitsModel) { m.BlockedTools = stringSet() }, "tool:delete_database is removed"},
		"a class removed": {func(m *orgLimitsModel) { m.BlockedClasses = stringSet("delete") }, "class:credential_access is removed"},
		"an amount raised": {func(m *orgLimitsModel) {
			m.AmountLimits = amountSet(fakeAmountLimit{"wire_transfer", "amount", 1000.5})
		}, "amount:wire_transfer:amount goes from 1000 to 1000.5"},
		"an amount moved": {func(m *orgLimitsModel) { m.AmountLimits = amountSet(fakeAmountLimit{"wire_transfer", "total", 10}) }, "amount:wire_transfer:amount is removed"},
	} {
		t.Run(name, func(t *testing.T) {
			state, plan := savedLimitsModel(), savedLimitsModel()
			tc.change(&plan)
			resp := modifyLimitsPlan(t, orgLimitsResourceFor(t, savedOrgLimits(), false), &state, &plan)
			if !resp.Diagnostics.HasError() {
				t.Fatal("a plan that a key cannot apply was accepted")
			}
			for _, want := range []string{tc.says, "can only tighten", "use_thothctl_session = true", "thothctl auth step-up --tenant-id tenant-a"} {
				if detail := resp.Diagnostics.Errors()[0].Detail(); !strings.Contains(detail, want) {
					t.Errorf("the error lacks %q:\n%s", want, detail)
				}
			}
			resp = modifyLimitsPlan(t, orgLimitsResourceFor(t, savedOrgLimits(), true), &state, &plan)
			if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 || !strings.Contains(resp.Diagnostics.Warnings()[0].Detail(), tc.says) {
				t.Fatalf("a signed-in admin should get one warning that names the limit: %v", resp.Diagnostics)
			}
		})
	}
}

func TestOrgLimitsPlanAcceptsATightening(t *testing.T) {
	state, plan := savedLimitsModel(), savedLimitsModel()
	plan.BlockedTools = stringSet("delete_database", "drop_table")
	plan.AmountLimits = amountSet(fakeAmountLimit{"wire_transfer", "amount", 10})
	if resp := modifyLimitsPlan(t, orgLimitsResourceFor(t, savedOrgLimits(), false), &state, &plan); len(resp.Diagnostics) != 0 {
		t.Fatalf("diagnostics %v", resp.Diagnostics)
	}
}

func TestOrgLimitsPlanWaitsForValuesItDoesNotKnow(t *testing.T) {
	state, plan := savedLimitsModel(), savedLimitsModel()
	plan.BlockedTools = types.SetUnknown(types.StringType)
	if resp := modifyLimitsPlan(t, orgLimitsResourceFor(t, savedOrgLimits(), false), &state, &plan); len(resp.Diagnostics) != 0 {
		t.Fatalf("diagnostics %v", resp.Diagnostics)
	}
	plan.BlockedTools = types.SetValueMust(types.StringType, []attr.Value{types.StringUnknown()})
	if resp := modifyLimitsPlan(t, orgLimitsResourceFor(t, savedOrgLimits(), false), &state, &plan); len(resp.Diagnostics) != 0 {
		t.Fatalf("diagnostics %v", resp.Diagnostics)
	}
}

func TestOrgLimitsPlanWarnsAKeyAboutADestroy(t *testing.T) {
	state := savedLimitsModel()
	resp := modifyLimitsPlan(t, orgLimitsResourceFor(t, savedOrgLimits(), false), &state, nil)
	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 || !strings.Contains(resp.Diagnostics.Warnings()[0].Detail(), "terraform state rm") {
		t.Fatalf("diagnostics %v", resp.Diagnostics)
	}
	none := limitsModel(stringSet(), stringSet(), amountSet())
	if resp := modifyLimitsPlan(t, orgLimitsResourceFor(t, &fakeOrgLimits{}, false), &none, nil); len(resp.Diagnostics) != 0 {
		t.Fatalf("a destroy that removes no limit warned: %v", resp.Diagnostics)
	}
}

func TestOrgLimitsExplainWhatThothRefused(t *testing.T) {
	for code, tc := range map[string]struct {
		status int
		says   string
	}{
		"org_limits_loosening_needs_person": {http.StatusForbidden, "use_thothctl_session = true"},
		"mfa_required":                      {http.StatusForbidden, "thothctl auth step-up --tenant-id tenant-a"},
		"forbidden":                         {http.StatusForbidden, "Only an org admin"},
		"org_limits_conflict":               {http.StatusConflict, "Plan again and apply"},
		"plan_required":                     {http.StatusForbidden, "paid plan"},
		"org_limits_unavailable":            {http.StatusServiceUnavailable, "Try again"},
		"audit_unavailable":                 {http.StatusServiceUnavailable, "Try again"},
	} {
		t.Run(code, func(t *testing.T) {
			api := savedOrgLimits()
			api.answer, api.answerStatus = code, tc.status
			resp := updateLimits(t, orgLimitsResourceFor(t, api, false), limitsModel(stringSet(), stringSet(), amountSet()))
			if !resp.Diagnostics.HasError() {
				t.Fatal("the refusal was swallowed")
			}
			if detail := resp.Diagnostics.Errors()[0].Detail(); !strings.Contains(detail, tc.says) || !strings.Contains(detail, "Nothing was changed") {
				t.Fatalf("detail %s", detail)
			}
		})
	}
}

func deleteLimits(t *testing.T, r *orgLimitsResource, state orgLimitsModel) resource.DeleteResponse {
	t.Helper()
	resp := resource.DeleteResponse{State: limitsState(t, &state)}
	r.Delete(context.Background(), resource.DeleteRequest{State: limitsState(t, &state)}, &resp)
	return resp
}

func TestOrgLimitsDestroyIsRefusedForAKeyAndMadeForAPerson(t *testing.T) {
	api := savedOrgLimits()
	resp := deleteLimits(t, orgLimitsResourceFor(t, api, false), savedLimitsModel())
	if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "still in Terraform state") || !api.configured {
		t.Fatalf("diagnostics %v, configured %v", resp.Diagnostics, api.configured)
	}
	if resp := deleteLimits(t, orgLimitsResourceFor(t, api, true), savedLimitsModel()); resp.Diagnostics.HasError() || api.configured {
		t.Fatalf("diagnostics %v, configured %v", resp.Diagnostics, api.configured)
	}
	if resp := deleteLimits(t, orgLimitsResourceFor(t, &fakeOrgLimits{}, false), limitsModel(stringSet(), stringSet(), amountSet())); resp.Diagnostics.HasError() {
		t.Fatalf("removing nothing failed: %v", resp.Diagnostics)
	}
}

func TestOrgLimitsDestroyKeepsLimitsThatChangedSinceTheyWereRead(t *testing.T) {
	api := savedOrgLimits()
	api.revision = 8
	if resp := deleteLimits(t, orgLimitsResourceFor(t, api, true), savedLimitsModel()); !resp.Diagnostics.HasError() || !api.configured {
		t.Fatalf("diagnostics %v, configured %v", resp.Diagnostics, api.configured)
	}
}

func TestOrgLimitsSchemaTakesLimitsOnly(t *testing.T) {
	settable := map[string]bool{"blocked_tools": true, "blocked_classes": true, "amount_limits": true}
	for name, a := range orgLimitsSchema(t).GetAttributes() {
		if a.IsOptional() != settable[name] || a.IsRequired() {
			t.Errorf("attribute %q: optional %v, required %v", name, a.IsOptional(), a.IsRequired())
		}
	}
}

func TestOrgLimitsSchemaRefusesNamesThothWouldRewriteOrRefuse(t *testing.T) {
	sch := orgLimitsSchema(t)
	setProblems := func(name string, value types.Set) bool {
		resp := validator.SetResponse{}
		for _, v := range sch.Attributes[name].(interface{ SetValidators() []validator.Set }).SetValidators() {
			v.ValidateSet(context.Background(), validator.SetRequest{ConfigValue: value}, &resp)
		}
		return resp.Diagnostics.HasError()
	}
	for tool, ok := range map[string]bool{
		"delete_database": true, "mcp__github__push": true, "server/tool:v2": true, "Delete_Database": false, "wire*": false, "a b": false, "": false, "ｗire": false, strings.Repeat("a", 257): false,
	} {
		if setProblems("blocked_tools", stringSet(tool)) == ok {
			t.Errorf("blocked tool %q: want accepted %v", tool, ok)
		}
	}
	for class, ok := range map[string]bool{"delete": true, "sensitive_data_access": true, "Delete": false, "everything": false} {
		if setProblems("blocked_classes", stringSet(class)) == ok {
			t.Errorf("blocked class %q: want accepted %v", class, ok)
		}
	}
	inner := sch.Attributes["amount_limits"].(schema.SetNestedAttribute).NestedObject.Attributes
	for value, ok := range map[float64]bool{0: true, 12.5: true, 1e15: true, -1: false, 2e15: false} {
		resp := validator.Float64Response{}
		for _, v := range inner["max"].(schema.Float64Attribute).Validators {
			v.ValidateFloat64(context.Background(), validator.Float64Request{ConfigValue: types.Float64Value(value)}, &resp)
		}
		if resp.Diagnostics.HasError() == ok {
			t.Errorf("max %v: want accepted %v", value, ok)
		}
	}
}
