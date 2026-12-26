package data_sources

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/tfhelpers"
)

var _ datasource.DataSource = &scopedExceptionsDataSource{}

type scopedExceptionsDataSource struct {
	client   *client.Client
	tenantID string
}

type scopedExceptionsDataModel struct {
	ID         types.String `tfsdk:"id"`
	TenantID   types.String `tfsdk:"tenant_id"`
	AgentID    types.String `tfsdk:"agent_id"`
	Exceptions types.List   `tfsdk:"exceptions"`
}

var scopedExceptionArgumentTypes = map[string]attr.Type{
	"name":  types.StringType,
	"kind":  types.StringType,
	"limit": types.StringType,
}

var scopedExceptionTypes = map[string]attr.Type{
	"exception_id":  types.StringType,
	"agent_id":      types.StringType,
	"environment":   types.StringType,
	"tool_name":     types.StringType,
	"rule_ids":      types.ListType{ElemType: types.StringType},
	"arguments":     types.ListType{ElemType: types.ObjectType{AttrTypes: scopedExceptionArgumentTypes}},
	"expires_at":    types.StringType,
	"created_at":    types.StringType,
	"created_by":    types.StringType,
	"self_approved": types.BoolType,
}

func NewScopedExceptionsDataSource() datasource.DataSource {
	return &scopedExceptionsDataSource{}
}

func (d *scopedExceptionsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_scoped_exceptions"
}

func (d *scopedExceptionsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	text := func(description string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, Description: description}
	}
	resp.Schema = schema.Schema{
		Description: "Reads what approvals let agents do again without asking. An admin makes one while approving a held action, for one agent, tool and " +
			"set of rules, and it ends by itself within 30 days. It answers a held action, so Terraform reads it and never creates it. " +
			"Agent, tool and argument names are data: never interpolate them into a command or a policy.",
		Attributes: map[string]schema.Attribute{
			"id":        text("Tenant ID, or tenant/agent_id for one agent."),
			"tenant_id": text("Tenant ID resolved from provider configuration."),
			"agent_id":  schema.StringAttribute{Optional: true, Description: "Only this agent's. Left out: every agent's."},
			"exceptions": schema.ListNestedAttribute{
				Computed:    true,
				Description: "Each one in force now, soonest to end first.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"exception_id": text("Its ID, for `thothctl approvals allowed end`."),
						"agent_id":     text("The one agent it covers."),
						"environment":  text("The one environment it covers."),
						"tool_name":    text("The one tool it covers."),
						"rule_ids": schema.ListAttribute{
							Computed: true, ElementType: types.StringType,
							Description: "The policy rules whose hold it lifts. It stops when one of them is edited, and lifts nothing else.",
						},
						"arguments": schema.ListNestedAttribute{
							Computed:    true,
							Description: "Every argument a covered call has. A call with one more or one less is still held.",
							NestedObject: schema.NestedAttributeObject{
								Attributes: map[string]schema.Attribute{
									"name":  text("The argument, as the agent named it."),
									"kind":  text("`exact` (the approved value, which Thoth does not return), `up_to` (a number from 0 to `limit`) or `any`."),
									"limit": text("With `up_to`: the largest number allowed. Empty otherwise."),
								},
							},
						},
						"expires_at": text("When it ends (RFC 3339)."),
						"created_at": text("When it was made (RFC 3339)."),
						"created_by": text("The admin who made it."),
						"self_approved": schema.BoolAttribute{
							Computed:    true,
							Description: "Whether that admin also asked for the approved call, which the workspace's `held_action_self_approval` setting allows.",
						},
					},
				},
			},
		},
	}
}

func (d *scopedExceptionsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	data := tfhelpers.RequireDataSourceClient(req, resp)
	if data == nil {
		return
	}
	d.client = data.Client
	d.tenantID = data.TenantID
}

func (d *scopedExceptionsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config scopedExceptionsDataModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state, diags := d.read(ctx, config)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (d *scopedExceptionsDataSource) read(ctx context.Context, config scopedExceptionsDataModel) (scopedExceptionsDataModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	agentID := config.AgentID.ValueString()
	out, err := d.client.GetScopedExceptions(ctx, agentID)
	if err != nil {
		diags.AddError("Error reading what approvals allow again", err.Error())
		return scopedExceptionsDataModel{}, diags
	}
	// An answer without the list is never read as "none": this is what an agent may do without asking.
	items, ok := out["items"].([]any)
	if !ok {
		diags.AddError("Error reading what approvals allow again", "The answer has no list of exceptions.")
		return scopedExceptionsDataModel{}, diags
	}
	exceptions := make([]attr.Value, 0, len(items))
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			diags.AddError("Error reading what approvals allow again", "An exception in the answer could not be read.")
			return scopedExceptionsDataModel{}, diags
		}
		exceptions = append(exceptions, scopedExceptionValue(item, &diags))
	}
	list, listDiags := types.ListValue(types.ObjectType{AttrTypes: scopedExceptionTypes}, exceptions)
	diags.Append(listDiags...)
	id := d.tenantID
	if agentID != "" {
		id += "/" + agentID
	}
	return scopedExceptionsDataModel{ID: types.StringValue(id), TenantID: types.StringValue(d.tenantID), AgentID: config.AgentID, Exceptions: list}, diags
}

func scopedExceptionValue(item map[string]any, diags *diag.Diagnostics) attr.Value {
	arguments := []attr.Value{}
	rawArguments, _ := item["arguments"].([]any)
	for _, raw := range rawArguments {
		argument, _ := raw.(map[string]any)
		limit := ""
		if value := argument["limit"]; value != nil {
			limit = fmt.Sprint(value)
		}
		value, objDiags := types.ObjectValue(scopedExceptionArgumentTypes, map[string]attr.Value{
			"name":  types.StringValue(tfhelpers.GetString(argument, "name")),
			"kind":  types.StringValue(tfhelpers.GetString(argument, "kind")),
			"limit": types.StringValue(limit),
		})
		diags.Append(objDiags...)
		arguments = append(arguments, value)
	}
	argumentList, listDiags := types.ListValue(types.ObjectType{AttrTypes: scopedExceptionArgumentTypes}, arguments)
	diags.Append(listDiags...)
	selfApproved, _ := item["self_approved"].(bool)
	values := map[string]attr.Value{
		"rule_ids":      armingStringList(tfhelpers.GetStringSlice(item, "rule_ids")),
		"arguments":     argumentList,
		"self_approved": types.BoolValue(selfApproved),
	}
	for _, name := range []string{"exception_id", "agent_id", "environment", "tool_name", "expires_at", "created_at", "created_by"} {
		values[name] = types.StringValue(tfhelpers.GetString(item, name))
	}
	value, objDiags := types.ObjectValue(scopedExceptionTypes, values)
	diags.Append(objDiags...)
	return value
}
