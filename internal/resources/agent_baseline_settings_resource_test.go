package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
)

const baselineTestPath = "/tenant-a/thoth/v1/agents/billing%2Fagent/baseline"

// baselineAPI answers as govapi does: the state fields sit under "state". Like govapi for an API key, it accepts
// set_deviation and refuses every other transition with 403, and only once a revision is accepted.
type baselineAPI struct {
	mu       sync.Mutex
	state    string
	mode     string
	action   string
	accepted int
	enabled  bool
	posts    []map[string]any
	gets     int
}

func newBaselineAPI(state string) *baselineAPI {
	return &baselineAPI{state: state, mode: "observe", action: "hold", accepted: 3, enabled: true}
}

func (a *baselineAPI) status() map[string]any {
	if !a.enabled {
		return map[string]any{"enabled": false, "state": map[string]any{"state": "off"}}
	}
	return map[string]any{
		"enabled": true,
		"state": map[string]any{
			"state": a.state, "accepted_revision": a.accepted, "deviation_mode": a.mode, "deviation_action": a.action,
		},
		"window_stats": map[string]any{"days": 9, "actions": 120, "sessions": 14},
	}
}

func (a *baselineAPI) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		raw := r.URL.RawPath
		if raw == "" {
			raw = r.URL.EscapedPath()
		}
		switch {
		case r.Method == http.MethodGet && raw == baselineTestPath:
			a.gets++
			_ = json.NewEncoder(w).Encode(a.status())
		case r.Method == http.MethodPost && raw == baselineTestPath+"/transitions":
			body := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			a.posts = append(a.posts, body)
			if body["action"] != "set_deviation" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "an API key cannot do this", "code": "person_required"})
				return
			}
			if a.state != "accepted" && a.state != "drift_review" {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "not in a state that takes deviation settings", "code": "invalid_state"})
				return
			}
			a.mode, a.action = body["deviation_mode"].(string), body["deviation_action"].(string)
			_ = json.NewEncoder(w).Encode(a.status())
		default:
			t.Errorf("unexpected request %s %s (raw %s)", r.Method, r.URL.Path, raw)
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func newBaselineSettingsResource(t *testing.T, api *baselineAPI) *agentBaselineSettingsResource {
	t.Helper()
	server := httptest.NewServer(api.handler(t))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	return &agentBaselineSettingsResource{client: c}
}

func baselinePlan(mode, action string) agentBaselineSettingsModel {
	return agentBaselineSettingsModel{
		AgentID: types.StringValue("billing/agent"), DeviationMode: types.StringValue(mode), DeviationAction: types.StringValue(action),
	}
}

func TestBaselineSettingsSendsOnlySetDeviationAndEscapesTheAgent(t *testing.T) {
	api := newBaselineAPI("accepted")
	r := newBaselineSettingsResource(t, api)
	got, err := r.apply(context.Background(), baselinePlan("enforce", "deny"))
	if err != nil {
		t.Fatal(err)
	}
	if len(api.posts) != 1 {
		t.Fatalf("posts %+v", api.posts)
	}
	// The body is exactly the one transition an API key may make, and carries nothing else.
	want := map[string]any{"action": "set_deviation", "deviation_mode": "enforce", "deviation_action": "deny"}
	if len(api.posts[0]) != len(want) || api.posts[0]["action"] != "set_deviation" || api.posts[0]["deviation_mode"] != "enforce" || api.posts[0]["deviation_action"] != "deny" {
		t.Fatalf("body %+v", api.posts[0])
	}
	if got.DeviationMode.ValueString() != "enforce" || got.DeviationAction.ValueString() != "deny" || got.BaselineState.ValueString() != "accepted" ||
		got.AcceptedRevision.ValueInt64() != 3 || got.ID.ValueString() != "billing/agent" {
		t.Fatalf("state %+v", got)
	}
}

func TestBaselineSettingsAdoptsSettingsAlreadyInPlaceWithoutAWrite(t *testing.T) {
	api := newBaselineAPI("accepted")
	api.mode, api.action = "enforce", "hold"
	r := newBaselineSettingsResource(t, api)
	got, err := r.apply(context.Background(), baselinePlan("enforce", "hold"))
	if err != nil {
		t.Fatal(err)
	}
	if len(api.posts) != 0 {
		t.Fatalf("a matching plan must not write (no audit entry): %+v", api.posts)
	}
	if got.DeviationMode.ValueString() != "enforce" {
		t.Fatalf("state %+v", got)
	}
}

func TestBaselineSettingsRefuseABaselineNobodyAcceptedWithoutWriting(t *testing.T) {
	for _, state := range []string{"off", "learning", "ready_to_review", "proposed", "declined"} {
		api := newBaselineAPI(state)
		r := newBaselineSettingsResource(t, api)
		_, err := r.apply(context.Background(), baselinePlan("enforce", "hold"))
		if err == nil {
			t.Fatalf("%s: expected an error", state)
		}
		// The error names the state and says accepting is a person's step.
		message := err.Error()
		if !strings.Contains(message, `"`+state+`"`) || !strings.Contains(message, "person") || !strings.Contains(message, "thothctl agents baseline") {
			t.Fatalf("%s: unhelpful error %q", state, message)
		}
		if len(api.posts) != 0 {
			t.Fatalf("%s: wrote to a baseline that is not accepted: %+v", state, api.posts)
		}
	}
}

func TestBaselineSettingsAcceptDuringADriftReview(t *testing.T) {
	api := newBaselineAPI("drift_review")
	r := newBaselineSettingsResource(t, api)
	if _, err := r.apply(context.Background(), baselinePlan("observe", "deny")); err != nil {
		t.Fatal(err)
	}
	if len(api.posts) != 1 {
		t.Fatalf("posts %+v", api.posts)
	}
}

func TestBaselineSettingsWithoutTheFeature(t *testing.T) {
	api := newBaselineAPI("accepted")
	api.enabled = false
	r := newBaselineSettingsResource(t, api)
	if _, err := r.apply(context.Background(), baselinePlan("enforce", "hold")); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("err %v", err)
	}
	if len(api.posts) != 0 {
		t.Fatalf("posts %+v", api.posts)
	}
	_, found, enabled, err := r.read(context.Background(), "billing/agent")
	if err != nil || !found || enabled {
		t.Fatalf("read found=%v enabled=%v err=%v", found, enabled, err)
	}
}

func TestBaselineSettingsReadDefaultsAndBothAnswerShapes(t *testing.T) {
	nested := flattenAgentBaselineSettings(map[string]any{"enabled": true, "state": map[string]any{"state": "accepted", "accepted_revision": float64(2)}}, "a")
	if nested.DeviationMode.ValueString() != "off" || nested.DeviationAction.ValueString() != "hold" || nested.BaselineState.ValueString() != "accepted" || nested.AcceptedRevision.ValueInt64() != 2 {
		t.Fatalf("nested %+v", nested)
	}
	flat := flattenAgentBaselineSettings(map[string]any{"state": "drift_review", "deviation_mode": "enforce", "deviation_action": "deny", "accepted_revision": float64(4)}, "a")
	if flat.DeviationMode.ValueString() != "enforce" || flat.DeviationAction.ValueString() != "deny" || flat.BaselineState.ValueString() != "drift_review" || flat.AcceptedRevision.ValueInt64() != 4 {
		t.Fatalf("flat %+v", flat)
	}
}

func TestBaselineSettingsResetReturnsToObserveAndHoldOnlyWhenNeeded(t *testing.T) {
	// Changed settings on an accepted baseline: one write, to what accepting sets.
	api := newBaselineAPI("accepted")
	api.mode, api.action = "enforce", "deny"
	r := newBaselineSettingsResource(t, api)
	if err := r.reset(context.Background(), "billing/agent"); err != nil {
		t.Fatal(err)
	}
	if len(api.posts) != 1 || api.posts[0]["action"] != "set_deviation" || api.posts[0]["deviation_mode"] != "observe" || api.posts[0]["deviation_action"] != "hold" {
		t.Fatalf("posts %+v", api.posts)
	}
	// Already the default: nothing is written.
	if err := r.reset(context.Background(), "billing/agent"); err != nil || len(api.posts) != 1 {
		t.Fatalf("err %v posts %+v", err, api.posts)
	}
	// A baseline that is not accepted has nothing to reset, and a destroy must not fail on it.
	other := newBaselineAPI("declined")
	other.mode, other.action = "off", "deny"
	r2 := newBaselineSettingsResource(t, other)
	if err := r2.reset(context.Background(), "billing/agent"); err != nil || len(other.posts) != 0 {
		t.Fatalf("err %v posts %+v", err, other.posts)
	}
}

// The design decision, pinned: accepting, declining, starting and stopping a baseline are a person's steps, so
// they are not attributes. A new attribute here fails this test and must be argued in review.
func TestBaselineSettingsHasNoAttributeForAPersonsSteps(t *testing.T) {
	var resp resource.SchemaResponse
	(&agentBaselineSettingsResource{}).Schema(context.Background(), resource.SchemaRequest{}, &resp)
	var names []string
	for name := range resp.Schema.Attributes {
		names = append(names, name)
	}
	sort.Strings(names)
	want := []string{"accepted_revision", "agent_id", "baseline_state", "deviation_action", "deviation_mode", "id"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("attributes %v, want %v", names, want)
	}
}

// Every write the resource can make, across create, update and destroy, is set_deviation: the one transition an
// API key may make (owner decision, 25 November 2026). A refusal for anything else is the server's, and the
// resource never asks.
func TestBaselineSettingsOnlyEverAsksForSetDeviation(t *testing.T) {
	api := newBaselineAPI("accepted")
	r := newBaselineSettingsResource(t, api)
	ctx := context.Background()
	for _, plan := range []agentBaselineSettingsModel{baselinePlan("enforce", "deny"), baselinePlan("observe", "hold"), baselinePlan("off", "hold")} {
		if _, err := r.apply(ctx, plan); err != nil {
			t.Fatal(err)
		}
	}
	api.mode, api.action = "enforce", "deny"
	if err := r.reset(ctx, "billing/agent"); err != nil {
		t.Fatal(err)
	}
	if len(api.posts) < 3 {
		t.Fatalf("posts %+v", api.posts)
	}
	for _, body := range api.posts {
		if body["action"] != "set_deviation" {
			t.Fatalf("a write other than set_deviation: %+v", body)
		}
	}
}

func TestBaselineSettingsRelaysAServerRefusalOnWrite(t *testing.T) {
	api := newBaselineAPI("accepted")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(api.status())
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "a fresh sign-in is needed", "code": "step_up_required"})
	}))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	r := &agentBaselineSettingsResource{client: c}
	if _, err := r.apply(context.Background(), baselinePlan("enforce", "hold")); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err %v", err)
	}
}
