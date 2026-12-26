package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
)

// fakeAgentOwners answers as govapi's agent_owners.go does for one agent, "support/bot": a save takes exactly
// {revision, user_ids}, a stale revision is refused, and so is an API key.
type fakeAgentOwners struct {
	mu       sync.Mutex
	gone     bool
	owners   []string
	revision int64
	bodies   []map[string]any
	calls    int
	// answer replaces the reply to a save with an error code and a status.
	answer       string
	answerStatus int
}

func (a *fakeAgentOwners) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	refuse := func(status int, code string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "message": "refused: " + code})
	}
	if a.gone || r.URL.EscapedPath() != "/tenant-a/thoth/agents/support%2Fbot/owners" {
		refuse(404, "not_found")
		return
	}
	if r.Method == http.MethodPut {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		a.bodies = append(a.bodies, body)
		revision, _ := body["revision"].(float64)
		ids, listed := body["user_ids"].([]any)
		switch {
		case r.Header.Get("X-Api-Key") != "":
			refuse(403, "agent_owners_need_person")
			return
		case a.answer != "":
			refuse(a.answerStatus, a.answer)
			return
		case len(body) != 2 || !listed:
			refuse(400, "invalid_agent_owners")
			return
		case int64(revision) != a.revision:
			refuse(409, "agent_owners_conflict")
			return
		}
		a.owners, a.revision = []string{}, a.revision+1
		for _, id := range ids {
			a.owners = append(a.owners, id.(string))
		}
	}
	people := []map[string]string{}
	for _, id := range a.owners {
		people = append(people, map[string]string{"user_id": id, "email": id + "@example.com", "assigned_by": "user_admin", "assigned_at": "2026-12-26T01:00:00Z"})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"agent_id": "support/bot", "owners": people, "revision": a.revision})
}

func agentOwnersResourceFor(t *testing.T, api *fakeAgentOwners, person bool) *agentOwnersResource {
	t.Helper()
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	cfg := client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "key"}
	if person {
		cfg.APIKey, cfg.AuthToken = "", "user-token"
	}
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &agentOwnersResource{client: c}
}

func ownersState(t *testing.T, r *agentOwnersResource, revision int64, ids ...string) tfsdk.State {
	t.Helper()
	state := emptyState(t, r)
	m := agentOwnersModel{ID: types.StringValue("support/bot"), AgentID: types.StringValue("support/bot"), UserIDs: reviewerSet(ids...), Revision: types.Int64Value(revision)}
	if diags := state.Set(context.Background(), &m); diags.HasError() {
		t.Fatal(diags)
	}
	return state
}

func createOwners(t *testing.T, r *agentOwnersResource, ids ...string) resource.CreateResponse {
	t.Helper()
	plan := ownersState(t, r, 0, ids...)
	resp := resource.CreateResponse{State: emptyState(t, r)}
	r.Create(context.Background(), resource.CreateRequest{Plan: tfsdk.Plan(plan)}, &resp)
	return resp
}

func updateOwners(t *testing.T, r *agentOwnersResource, state tfsdk.State, ids ...string) resource.UpdateResponse {
	t.Helper()
	resp := resource.UpdateResponse{State: state}
	r.Update(context.Background(), resource.UpdateRequest{State: state, Plan: tfsdk.Plan(ownersState(t, r, 0, ids...))}, &resp)
	return resp
}

func ownersOf(t *testing.T, state tfsdk.State) agentOwnersModel {
	t.Helper()
	var m agentOwnersModel
	if diags := state.Get(context.Background(), &m); diags.HasError() {
		t.Fatal(diags)
	}
	return m
}

func wantRefusal(t *testing.T, diags diag.Diagnostics, words string) {
	t.Helper()
	if !diags.HasError() || !strings.Contains(diags.Errors()[0].Summary()+" "+diags.Errors()[0].Detail(), words) {
		t.Fatalf("want a refusal that says %q, got %v", words, diags)
	}
}

func TestAgentOwnersAreCreatedUpdatedAndDestroyed(t *testing.T) {
	api := &fakeAgentOwners{}
	r := agentOwnersResourceFor(t, api, true)
	created := createOwners(t, r, "user_bo", "user_ana")
	if created.Diagnostics.HasError() {
		t.Fatal(created.Diagnostics)
	}
	m := ownersOf(t, created.State)
	if m.ID.ValueString() != "support/bot" || m.Revision.ValueInt64() != 1 || !m.UserIDs.Equal(reviewerSet("user_ana", "user_bo")) {
		t.Fatalf("state %+v", m)
	}
	updated := updateOwners(t, r, created.State, "user_cy")
	if updated.Diagnostics.HasError() || api.bodies[1]["revision"] != float64(1) || len(api.owners) != 1 || api.owners[0] != "user_cy" {
		t.Fatalf("%v %v %v", updated.Diagnostics, api.bodies, api.owners)
	}
	destroyed := resource.DeleteResponse{State: updated.State}
	r.Delete(context.Background(), resource.DeleteRequest{State: updated.State}, &destroyed)
	if destroyed.Diagnostics.HasError() || len(api.owners) != 0 || api.revision != 3 {
		t.Fatalf("%v %v", destroyed.Diagnostics, api.owners)
	}
}

// Terraform shows only what it knows, so a create never removes an owner the plan did not show.
func TestAgentOwnersCreateRefusesToRemoveSomeone(t *testing.T) {
	api := &fakeAgentOwners{owners: []string{"user_other"}, revision: 4}
	r := agentOwnersResourceFor(t, api, true)
	resp := createOwners(t, r, "user_ana")
	wantRefusal(t, resp.Diagnostics, "terraform import")
	if len(api.bodies) != 0 {
		t.Fatalf("nothing is sent: %v", api.bodies)
	}
	if resp := createOwners(t, r, "user_ana", "user_other"); resp.Diagnostics.HasError() || api.revision != 5 {
		t.Fatalf("adding to the owners is fine: %v", resp.Diagnostics)
	}
}

// The plan was made against the list in state. Someone who saved since keeps their change.
func TestAgentOwnersThatChangedSinceThePlanStay(t *testing.T) {
	api := &fakeAgentOwners{owners: []string{"user_new"}, revision: 8}
	r := agentOwnersResourceFor(t, api, true)
	state := ownersState(t, r, 7, "user_ana")
	wantRefusal(t, updateOwners(t, r, state, "user_bo").Diagnostics, "Run the plan again")
	resp := resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, &resp)
	wantRefusal(t, resp.Diagnostics, "Run the plan again")
	if len(api.owners) != 1 || api.owners[0] != "user_new" {
		t.Fatalf("owners %v", api.owners)
	}
}

func TestAgentOwnersNeedASignedInPerson(t *testing.T) {
	api := &fakeAgentOwners{}
	r := agentOwnersResourceFor(t, api, false)
	wantRefusal(t, createOwners(t, r, "user_ana").Diagnostics, "use_thothctl_session")
	state := ownersState(t, r, 0, "user_ana")
	wantRefusal(t, updateOwners(t, r, state, "user_bo").Diagnostics, "use_thothctl_session")
	resp := resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, &resp)
	wantRefusal(t, resp.Diagnostics, "use_thothctl_session")
	if api.calls != 0 {
		t.Fatal("nothing is sent")
	}
}

func TestAgentOwnersReadShowsDriftAndAnAgentThatIsGone(t *testing.T) {
	api := &fakeAgentOwners{owners: []string{"user_b", "user_a"}, revision: 3}
	r := agentOwnersResourceFor(t, api, false)
	resp := resource.ReadResponse{State: ownersState(t, r, 1, "user_a")}
	r.Read(context.Background(), resource.ReadRequest{State: resp.State}, &resp)
	if m := ownersOf(t, resp.State); resp.Diagnostics.HasError() || !m.UserIDs.Equal(reviewerSet("user_a", "user_b")) || m.Revision.ValueInt64() != 3 {
		t.Fatalf("%+v %v", m, resp.Diagnostics)
	}
	api.gone = true
	r.Read(context.Background(), resource.ReadRequest{State: resp.State}, &resp)
	if resp.Diagnostics.HasError() || !resp.State.Raw.IsNull() {
		t.Fatalf("an agent that is gone leaves the state: %v", resp.Diagnostics)
	}
	person := agentOwnersResourceFor(t, api, true)
	state := ownersState(t, person, 3, "user_a")
	gone := resource.DeleteResponse{State: state}
	person.Delete(context.Background(), resource.DeleteRequest{State: state}, &gone)
	if gone.Diagnostics.HasError() {
		t.Fatalf("its owners went with it: %v", gone.Diagnostics)
	}
	wantRefusal(t, createOwners(t, person, "user_a").Diagnostics, "thoth_agent")
}

func TestAgentOwnersExplainWhatThothRefused(t *testing.T) {
	for _, tc := range []struct {
		status      int
		code, words string
	}{
		{422, "invalid_agent_owners", "verified, active member"},
		{403, "plan_required", "Enterprise"},
		{503, "agent_owners_unavailable", "Error setting the agent's owners"},
	} {
		api := &fakeAgentOwners{answer: tc.code, answerStatus: tc.status}
		wantRefusal(t, createOwners(t, agentOwnersResourceFor(t, api, true), "user_ana").Diagnostics, tc.words)
	}
}

func TestAgentOwnersImportTakesTheAgentID(t *testing.T) {
	r := agentOwnersResourceFor(t, &fakeAgentOwners{owners: []string{"user_a"}, revision: 1}, true)
	resp := resource.ImportStateResponse{State: emptyState(t, r)}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "support/bot"}, &resp)
	var id types.String
	if diags := resp.State.GetAttribute(context.Background(), path.Root("agent_id"), &id); diags.HasError() || id.ValueString() != "support/bot" {
		t.Fatalf("%v %v", id, diags)
	}
	read := resource.ReadResponse{State: resp.State}
	r.Read(context.Background(), resource.ReadRequest{State: resp.State}, &read)
	if m := ownersOf(t, read.State); !m.UserIDs.Equal(reviewerSet("user_a")) || m.ID.ValueString() != "support/bot" {
		t.Fatalf("%+v", m)
	}
}
