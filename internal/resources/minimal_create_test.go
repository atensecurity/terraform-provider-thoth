package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/meta"
)

// Terraform refuses a create whose saved state differs from the plan ("Provider produced inconsistent result after
// apply"), after the record exists in Thoth. An attribute left out of the configuration is null in the plan unless it is
// computed, so a create with only the required attributes must not save a value for one that is not computed.
func TestCreateWithOnlyRequiredAttributesSavesWhatWasPlanned(t *testing.T) {
	text := func(v string) tftypes.Value { return tftypes.NewValue(tftypes.String, v) }
	for name, tc := range map[string]struct {
		resource resource.Resource
		config   map[string]tftypes.Value
	}{
		"endpoint": {NewEndpointResource(), map[string]tftypes.Value{
			"endpoint_id": text("mcp-gateway"), "hostname": text("mcp-gateway"),
		}},
		"fleet": {NewFleetResource(), map[string]tftypes.Value{"name": text("dev")}},
		"browser policy": {NewBrowserPolicyResource(), map[string]tftypes.Value{
			"name": text("p"), "provider_name": text("chrome"), "policy_json": text("{}"),
		}},
		"browser provider":        {NewBrowserProviderResource(), map[string]tftypes.Value{"provider_name": text("chrome")}},
		"mdm provider":            {NewMDMProviderResource(), map[string]tftypes.Value{"provider_name": text("jamf")}},
		"evidence backfill":       {NewEvidenceBackfillResource(), nil},
		"decision field backfill": {NewDecisionFieldBackfillResource(), nil},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			var sch resource.SchemaResponse
			tc.resource.Schema(ctx, resource.SchemaRequest{}, &sch)
			objectType := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
			planned := map[string]tftypes.Value{}
			for attribute, kind := range objectType.AttributeTypes {
				switch value, set := tc.config[attribute]; {
				case set:
					planned[attribute] = value
				case sch.Schema.Attributes[attribute].IsComputed():
					planned[attribute] = tftypes.NewValue(kind, tftypes.UnknownValue)
				default:
					planned[attribute] = tftypes.NewValue(kind, nil)
				}
			}

			configured := tc.resource.(resource.ResourceWithConfigure)
			configured.Configure(ctx, resource.ConfigureRequest{ProviderData: echoClient(t)}, &resource.ConfigureResponse{})
			resp := resource.CreateResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(objectType, nil)}}
			tc.resource.Create(ctx, resource.CreateRequest{
				Plan: tfsdk.Plan{Schema: sch.Schema, Raw: tftypes.NewValue(objectType, planned)},
			}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}

			saved := map[string]tftypes.Value{}
			if err := resp.State.Raw.As(&saved); err != nil {
				t.Fatal(err)
			}
			for attribute, want := range planned {
				got := saved[attribute]
				if want.IsKnown() && !got.Equal(want) {
					t.Errorf("%s: planned %s, saved %s", attribute, want, got)
				}
				if !got.IsFullyKnown() {
					t.Errorf("%s: still unknown after the create", attribute)
				}
			}
		})
	}
}

// echoClient talks to a server that stores the last record it was sent and returns it, with the identifier Thoth adds.
func echoClient(t *testing.T) *meta.ClientData {
	t.Helper()
	record := map[string]any{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			record = map[string]any{}
			switch path.Base(r.URL.Path) {
			case "fleets":
				record["fleet_id"] = "fleet-1"
			case "policies":
				record["policy_id"], record["compiled_policy"] = "policy-1", map[string]any{}
			}
			_ = json.NewDecoder(r.Body).Decode(&record)
		}
		_ = json.NewEncoder(w).Encode(record)
	}))
	t.Cleanup(server.Close)
	c, err := client.New(client.Config{BaseURL: server.URL, TenantID: "tenant-a", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	return &meta.ClientData{Client: c, TenantID: "tenant-a"}
}
