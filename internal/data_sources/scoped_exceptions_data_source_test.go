package data_sources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
)

// The shape govapi's GET v1/scoped-exceptions returns (allow_again.go; the enforcer's scoped_exception_store.py).
const sampleScopedExceptions = `{"items": [{
  "exception_id": "sx_1", "tenant_id": "tenant-a", "agent_id": "invoice-assistant", "environment": "prod", "tool_name": "send_payment",
  "rule_ids": ["payments-need-approval"], "expires_at": "2027-01-08T14:05:00Z", "created_at": "2027-01-01T14:05:00Z",
  "created_by": "user_1", "self_approved": null, "last_used_at": null, "used": 4,
  "arguments": [{"name": "account", "kind": "exact", "limit": null}, {"name": "amount", "kind": "up_to", "limit": "1000000"}, {"name": "memo", "kind": "any", "limit": null}]}]}`

func scopedExceptionsSource(t *testing.T, status int, body string, requests *[]string) *scopedExceptionsDataSource {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*requests = append(*requests, r.Method+" "+r.URL.RequestURI())
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key", RetryMaxAttempts: 1, RetryMaxDelay: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return &scopedExceptionsDataSource{client: c, tenantID: "tenant-a"}
}

func TestScopedExceptionsReadsWhatOneAgentMayDoAgain(t *testing.T) {
	var requests []string
	got, diags := scopedExceptionsSource(t, http.StatusOK, sampleScopedExceptions, &requests).read(context.Background(),
		scopedExceptionsDataModel{AgentID: types.StringValue("invoice-assistant")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if len(requests) != 1 || requests[0] != "GET /tenant-a/thoth/v1/scoped-exceptions?agent_id=invoice-assistant" {
		t.Fatalf("requests %v", requests)
	}
	if got.ID.ValueString() != "tenant-a/invoice-assistant" || len(got.Exceptions.Elements()) != 1 {
		t.Fatalf("state %+v", got)
	}
	exception := got.Exceptions.Elements()[0].(types.Object).Attributes()
	for name, want := range map[string]string{
		"exception_id": `"sx_1"`, "tool_name": `"send_payment"`, "environment": `"prod"`, "rule_ids": `["payments-need-approval"]`,
		"expires_at": `"2027-01-08T14:05:00Z"`, "created_by": `"user_1"`, "self_approved": "false",
	} {
		if exception[name].String() != want {
			t.Errorf("%s: %s, want %s", name, exception[name], want)
		}
	}
	var arguments []string
	for _, el := range exception["arguments"].(types.List).Elements() {
		a := el.(types.Object).Attributes()
		arguments = append(arguments, a["name"].(types.String).ValueString()+"="+a["kind"].(types.String).ValueString()+":"+a["limit"].(types.String).ValueString())
	}
	if strings.Join(arguments, ",") != "account=exact:,amount=up_to:1000000,memo=any:" {
		t.Fatalf("arguments %v", arguments)
	}
	var schema datasource.SchemaResponse
	NewScopedExceptionsDataSource().Schema(context.Background(), datasource.SchemaRequest{}, &schema)
	if want := schema.Schema.Attributes["exceptions"].GetType(); !got.Exceptions.Type(context.Background()).Equal(want) {
		t.Fatalf("the value does not fit the schema: %v", want)
	}
}

func TestScopedExceptionsNeverReadsAFailureAsNone(t *testing.T) {
	for name, answer := range map[string]struct {
		status int
		body   string
	}{
		"no list":            {http.StatusOK, `{}`},
		"unreadable item":    {http.StatusOK, `{"items": ["x"]}`},
		"an older platform":  {http.StatusNotFound, `{"message": "This workspace's enforcer does not keep scoped exceptions yet"}`},
		"enforcer not there": {http.StatusBadGateway, `{"message": "The enforcer could not be reached"}`},
	} {
		var requests []string
		if _, diags := scopedExceptionsSource(t, answer.status, answer.body, &requests).read(context.Background(), scopedExceptionsDataModel{}); !diags.HasError() {
			t.Errorf("%s: read as an answer", name)
		}
	}
	var requests []string
	got, diags := scopedExceptionsSource(t, http.StatusOK, `{"items": []}`, &requests).read(context.Background(), scopedExceptionsDataModel{})
	if diags.HasError() || got.ID.ValueString() != "tenant-a" || len(got.Exceptions.Elements()) != 0 || requests[0] != "GET /tenant-a/thoth/v1/scoped-exceptions" {
		t.Fatalf("%v %+v %v", diags, got, requests)
	}
}
