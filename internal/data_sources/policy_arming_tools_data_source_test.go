package data_sources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
)

// The shape govapi's GET policies/arming-tools returns (thoth_policy_arming_tools.go).
const sampleArmingTools = `{
  "tenant_id": "tenant-a",
  "classes": [{"class": "sensitive_data_access", "truncated": false,
    "tools": [{"tool_name": "ehr_lookup", "agent_id": "agent-a", "scope": "agent"}, {"tool_name": "metabase_query", "agent_id": "", "scope": "every agent"}]}],
  "rule": {"policy_id": "p1", "environment": "prod", "name": "Hold publish", "after_tools": ["metabase_*"], "after_class": ["sensitive_data_access"]},
  "applies_within_seconds": 5, "applies_within_seconds_during_store_outage": 60, "how_it_works": "by the class declared for a tool"
}`

func armingSource(t *testing.T, body string, requests *[]string) *policyArmingToolsDataSource {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*requests = append(*requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		if r.Method != http.MethodGet {
			t.Errorf("a read-only data source sent %s", r.Method)
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key", RetryMaxAttempts: 1, RetryMaxDelay: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return &policyArmingToolsDataSource{client: c, tenantID: "tenant-a"}
}

func TestPolicyArmingToolsReadsOneRule(t *testing.T) {
	var requests []string
	config := policyArmingToolsDataModel{
		Classes:     types.ListNull(types.StringType),
		PolicyID:    types.StringValue("p1"),
		Environment: types.StringValue("prod"),
	}
	got, diags := armingSource(t, sampleArmingTools, &requests).read(context.Background(), config)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if len(requests) != 1 || requests[0] != "GET /tenant-a/thoth/policies/arming-tools?env=prod&policy_id=p1" {
		t.Fatalf("requests %v", requests)
	}
	if got.ID.ValueString() != "tenant-a/prod/p1" || got.AppliesWithinSeconds.ValueInt64() != 5 || got.AppliesWithinSecondsDuringOutage.ValueInt64() != 60 {
		t.Fatalf("state %+v", got)
	}
	var names []string
	for _, el := range got.Tools.Elements() {
		a := el.(types.Object).Attributes()
		names = append(names, a["class"].(types.String).ValueString()+":"+a["tool_name"].(types.String).ValueString()+":"+a["scope"].(types.String).ValueString())
	}
	if strings.Join(names, ",") != "sensitive_data_access:ehr_lookup:agent,sensitive_data_access:metabase_query:every agent" {
		t.Fatalf("tools %v", names)
	}
	if got.RuleAfterTools.String() != `["metabase_*"]` || got.RuleAfterClass.String() != `["sensitive_data_access"]` || len(got.Messages.Elements()) != 0 {
		t.Fatalf("rule %v %v %v", got.RuleAfterTools, got.RuleAfterClass, got.Messages)
	}
}

func TestPolicyArmingToolsSaysWhenNothingArms(t *testing.T) {
	var requests []string
	body := `{"tenant_id":"tenant-a","classes":[{"class":"sensitive_data_access","tools":[],"truncated":false,"message":"no tool is declared as sensitive_data_access, so no call arms this rule by its tool's class."}],"applies_within_seconds":5,"applies_within_seconds_during_store_outage":60}`
	config := policyArmingToolsDataModel{
		Classes:     types.ListValueMust(types.StringType, []attr.Value{types.StringValue("sensitive_data_access")}),
		PolicyID:    types.StringNull(),
		Environment: types.StringNull(),
	}
	got, diags := armingSource(t, body, &requests).read(context.Background(), config)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if requests[0] != "GET /tenant-a/thoth/policies/arming-tools?class=sensitive_data_access" {
		t.Fatalf("requests %v", requests)
	}
	if len(got.Tools.Elements()) != 0 || !strings.Contains(got.Messages.String(), "no call arms this rule") || got.ID.ValueString() != "tenant-a" {
		t.Fatalf("state %+v", got)
	}
}

func TestPolicyArmingToolsNeedsAnEnvironmentForARule(t *testing.T) {
	var requests []string
	config := policyArmingToolsDataModel{Classes: types.ListNull(types.StringType), PolicyID: types.StringValue("p1"), Environment: types.StringNull()}
	_, diags := armingSource(t, sampleArmingTools, &requests).read(context.Background(), config)
	if !diags.HasError() || len(requests) != 0 {
		t.Fatalf("diagnostics %v requests %v", diags, requests)
	}
}
