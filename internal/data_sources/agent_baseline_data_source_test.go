package data_sources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
)

func TestAgentBaselineReadsStatusAndReportWithoutWriting(t *testing.T) {
	var methods, paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		paths = append(paths, r.URL.EscapedPath()+"?"+r.URL.RawQuery)
		if strings.HasSuffix(r.URL.Path, "/report") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"state":       map[string]any{"state": "proposed"},
				"report_hash": "abc123", "revision": 3,
				"report": map[string]any{"revision": 3, "tools": []any{map[string]any{"name": "refund", "count": 40}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"enabled": true,
			"state": map[string]any{
				"state": "proposed", "window_id": "w1", "proposed_revision": 3, "accepted_revision": 0,
				"deviation_mode": "off", "deviation_action": "hold", "baseline_incomplete": true,
			},
			"window_stats":         map[string]any{"days": 9, "actions": 120, "sessions": 14},
			"minimums_not_met_now": []any{"sessions"},
		})
	}))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	status, err := c.GetAgentBaseline(context.Background(), "billing/agent")
	if err != nil {
		t.Fatal(err)
	}
	report, err := c.GetAgentBaselineReport(context.Background(), "billing/agent", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range methods {
		if m != http.MethodGet {
			t.Fatalf("a data source must only read, saw %v", methods)
		}
	}
	if paths[0] != "/tenant-a/thoth/v1/agents/billing%2Fagent/baseline?" || paths[1] != "/tenant-a/thoth/v1/agents/billing%2Fagent/baseline/report?" {
		t.Fatalf("paths %v", paths)
	}
	state := agentBaselineState(agentBaselineModel{AgentID: types.StringValue("billing/agent")}, status, report)
	if !state.Enabled.ValueBool() || state.State.ValueString() != "proposed" || state.ProposedRevision.ValueInt64() != 3 ||
		state.DeviationMode.ValueString() != "off" || !state.Incomplete.ValueBool() || state.WindowActions.ValueInt64() != 120 {
		t.Fatalf("state %+v", state)
	}
	if state.ReportRevision.ValueInt64() != 3 || state.ReportHash.ValueString() != "abc123" || !strings.Contains(state.ReportJSON.ValueString(), "refund") {
		t.Fatalf("report %+v", state)
	}
	if len(state.MinimumsNotMet.Elements()) != 1 {
		t.Fatalf("minimums %+v", state.MinimumsNotMet)
	}
}

func TestAgentBaselineWithoutReportOrFeature(t *testing.T) {
	state := agentBaselineState(agentBaselineModel{}, map[string]any{"enabled": false, "state": map[string]any{"state": "off"}}, nil)
	if state.Enabled.ValueBool() || state.State.ValueString() != "off" || !state.ReportHash.IsNull() || !state.ReportJSON.IsNull() || !state.ReportRevision.IsNull() {
		t.Fatalf("state %+v", state)
	}
	if !state.DeviationMode.IsNull() {
		t.Fatalf("an absent setting reads as null, got %+v", state.DeviationMode)
	}
}
