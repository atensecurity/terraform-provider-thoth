package data_sources

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/tfhelpers"
)

var _ datasource.DataSource = &effectiveSettingsDataSource{}

type effectiveSettingsDataSource struct {
	client   *client.Client
	tenantID string
}

type effectiveSettingsModel struct {
	ID       types.String `tfsdk:"id"`
	AgentID  types.String `tfsdk:"agent_id"`
	Settings types.Map    `tfsdk:"settings"`
}

// effectiveSettingAttrTypes is one layered setting as the resolver answers it. Stage 1 of the layered controls has one
// setting, `enforcement_mode`; the map is keyed by setting so later settings add keys and change nothing here.
func effectiveSettingAttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"value":        types.StringType,
		"source_layer": types.StringType,
		"locked":       types.BoolType,
		"reason":       types.StringType,
		"exception_id": types.StringType,
	}
}

func NewEffectiveSettingsDataSource() datasource.DataSource {
	return &effectiveSettingsDataSource{}
}

func (d *effectiveSettingsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_effective_settings"
}

func (d *effectiveSettingsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "What the layered controls resolve to for one registered agent: the value of each layered setting, which layer decided it " +
			"(`org`, `agent` or `product_default`), whether the agent layer may change it, and why. Today the one layered setting is " +
			"`enforcement_mode`, decided by the organisation enforcement floor (`thoth_org_floor`). It reads what the server resolves and " +
			"changes nothing; it is the same answer the enforcer acts on.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, Description: "The agent ID."},
			"agent_id": schema.StringAttribute{
				Required:    true,
				Description: "A registered agent. An agent that is not registered in this workspace is an error.",
			},
			"settings": schema.MapNestedAttribute{
				Computed:    true,
				Description: "The resolved settings, keyed by setting name (today `enforcement_mode`).",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"value":        schema.StringAttribute{Computed: true, Description: "The resolved value: `observe` or `enforce` for `enforcement_mode`."},
						"source_layer": schema.StringAttribute{Computed: true, Description: "The layer that decided it: `org`, `agent` or `product_default`."},
						"locked": schema.BoolAttribute{
							Computed:    true,
							Description: "True when the agent layer cannot loosen the value.",
						},
						"reason": schema.StringAttribute{
							Computed: true,
							Description: "Why: `org_floor`, `below_org_floor`, `org_exception`, `agent_mode`, `product_default`, or " +
								"`org_layer_unavailable` (Thoth could not read the floor, so it enforces).",
						},
						"exception_id": schema.StringAttribute{
							Computed:    true,
							Description: "The exception that lets the agent run below the floor, when one does (empty otherwise).",
						},
					},
				},
			},
		},
	}
}

func (d *effectiveSettingsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	data := tfhelpers.RequireDataSourceClient(req, resp)
	if data == nil {
		return
	}
	d.client = data.Client
	d.tenantID = data.TenantID
}

func (d *effectiveSettingsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config effectiveSettingsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state, diags := d.read(ctx, config.AgentID)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (d *effectiveSettingsDataSource) read(ctx context.Context, agent types.String) (effectiveSettingsModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	agentID := strings.TrimSpace(agent.ValueString())
	if agentID == "" {
		diags.AddAttributeError(path.Root("agent_id"), "agent_id is required", "Give the ID of a registered agent.")
		return effectiveSettingsModel{}, diags
	}
	out, err := d.client.GetAgentEffectiveSettings(ctx, agentID)
	if client.IsNotFound(err) {
		diags.AddAttributeError(path.Root("agent_id"), "Agent not found",
			"No registered agent has the ID "+agentID+" in this workspace. Register it first (`thoth_agent`), then read its effective settings.")
		return effectiveSettingsModel{}, diags
	}
	if err != nil {
		diags.AddError("Error reading the agent's effective settings", err.Error())
		return effectiveSettingsModel{}, diags
	}
	values := map[string]attr.Value{}
	for name, raw := range tfhelpers.GetMap(out, "settings") {
		setting, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		obj, objDiags := types.ObjectValue(effectiveSettingAttrTypes(), map[string]attr.Value{
			"value":        types.StringValue(tfhelpers.GetString(setting, "value")),
			"source_layer": types.StringValue(tfhelpers.GetString(setting, "source_layer")),
			"locked":       types.BoolValue(tfhelpers.GetBool(setting, "locked")),
			"reason":       types.StringValue(tfhelpers.GetString(setting, "reason")),
			"exception_id": types.StringValue(tfhelpers.GetString(setting, "exception_id")),
		})
		diags.Append(objDiags...)
		values[name] = obj
	}
	settings, mapDiags := types.MapValue(types.ObjectType{AttrTypes: effectiveSettingAttrTypes()}, values)
	diags.Append(mapDiags...)
	return effectiveSettingsModel{ID: types.StringValue(agentID), AgentID: types.StringValue(agentID), Settings: settings}, diags
}
