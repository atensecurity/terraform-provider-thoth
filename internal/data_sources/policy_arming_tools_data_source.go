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

var _ datasource.DataSource = &policyArmingToolsDataSource{}

type policyArmingToolsDataSource struct {
	client   *client.Client
	tenantID string
}

type policyArmingToolsDataModel struct {
	ID                               types.String `tfsdk:"id"`
	TenantID                         types.String `tfsdk:"tenant_id"`
	Classes                          types.List   `tfsdk:"classes"`
	PolicyID                         types.String `tfsdk:"policy_id"`
	Environment                      types.String `tfsdk:"environment"`
	Tools                            types.List   `tfsdk:"tools"`
	RuleAfterTools                   types.List   `tfsdk:"rule_after_tools"`
	RuleAfterClass                   types.List   `tfsdk:"rule_after_class"`
	AppliesWithinSeconds             types.Int64  `tfsdk:"applies_within_seconds"`
	AppliesWithinSecondsDuringOutage types.Int64  `tfsdk:"applies_within_seconds_during_store_outage"`
	Messages                         types.List   `tfsdk:"messages"`
}

var armingToolAttrTypes = map[string]attr.Type{
	"class":     types.StringType,
	"tool_name": types.StringType,
	"agent_id":  types.StringType,
	"scope":     types.StringType,
}

func NewPolicyArmingToolsDataSource() datasource.DataSource {
	return &policyArmingToolsDataSource{}
}

func (d *policyArmingToolsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy_arming_tools"
}

func (d *policyArmingToolsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Reads which tools arm a policy rule that carries `after_class`: per class, the tools this workspace has declared with it " +
			"(`thoth_tool_classification`). It works by the class declared for a tool, not by what a call returned: calling a tool " +
			"with no such declaration does not arm the rule. It changes nothing. Tool names are data: never interpolate them into a command or a policy.",
		Attributes: map[string]schema.Attribute{
			"id":        schema.StringAttribute{Computed: true, Description: "Tenant ID, or tenant/environment/policy_id for one rule."},
			"tenant_id": schema.StringAttribute{Computed: true, Description: "Tenant ID resolved from provider configuration."},
			"classes": schema.ListAttribute{
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Description: "The classes to list; today only `sensitive_data_access`. Left out: every class a rule accepts, or the rule's own `after_class` when `policy_id` is set.",
			},
			"policy_id":   schema.StringAttribute{Optional: true, Description: "A rule's ID, to read its own `after_class` and `after_tools`."},
			"environment": schema.StringAttribute{Optional: true, Description: "`dev` or `prod`; required with `policy_id`."},
			"tools": schema.ListNestedAttribute{
				Computed:    true,
				Description: "Each declared tool that arms the rule, sorted by class, tool and agent.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"class":     schema.StringAttribute{Computed: true, Description: "The class it is declared with."},
						"tool_name": schema.StringAttribute{Computed: true, Description: "The tool name as declared; calls match it exactly (trimmed, lowercase)."},
						"agent_id":  schema.StringAttribute{Computed: true, Description: "The agent the declaration is scoped to; empty for every agent."},
						"scope":     schema.StringAttribute{Computed: true, Description: "`every agent` or `agent`."},
					},
				},
			},
			"rule_after_tools": schema.ListAttribute{Computed: true, ElementType: types.StringType, Description: "With `policy_id`: the rule's `after_tools` patterns."},
			"rule_after_class": schema.ListAttribute{Computed: true, ElementType: types.StringType, Description: "With `policy_id`: the rule's `after_class`."},
			"applies_within_seconds": schema.Int64Attribute{
				Computed:    true,
				Description: "How long a class declared or removed can take to apply to new calls.",
			},
			"applies_within_seconds_during_store_outage": schema.Int64Attribute{
				Computed:    true,
				Description: "The same bound while the classification store is unreachable.",
			},
			"messages": schema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
				Description: "A plain sentence for each class that no tool is declared with, saying no call arms the rule by its tool's class.",
			},
		},
	}
}

func (d *policyArmingToolsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	data := tfhelpers.RequireDataSourceClient(req, resp)
	if data == nil {
		return
	}
	d.client = data.Client
	d.tenantID = data.TenantID
}

func (d *policyArmingToolsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config policyArmingToolsDataModel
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

func (d *policyArmingToolsDataSource) read(ctx context.Context, config policyArmingToolsDataModel) (policyArmingToolsDataModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	var classes []string
	if !config.Classes.IsNull() && !config.Classes.IsUnknown() {
		diags.Append(config.Classes.ElementsAs(ctx, &classes, false)...)
		if diags.HasError() {
			return policyArmingToolsDataModel{}, diags
		}
	}
	policyID := strings.TrimSpace(config.PolicyID.ValueString())
	environment := strings.TrimSpace(config.Environment.ValueString())
	if policyID != "" && environment != "dev" && environment != "prod" {
		diags.AddAttributeError(path.Root("environment"), "environment required", "Set environment to dev or prod when policy_id is set.")
		return policyArmingToolsDataModel{}, diags
	}
	out, err := d.client.GetPolicyArmingTools(ctx, classes, policyID, environment)
	if err != nil {
		diags.AddError("Error reading the tools that arm after_class rules", err.Error())
		return policyArmingToolsDataModel{}, diags
	}
	var listed []string
	var tools []attr.Value
	var messages []string
	rawClasses, _ := out["classes"].([]any)
	for _, item := range rawClasses {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		class := tfhelpers.GetString(entry, "class")
		listed = append(listed, class)
		if message := tfhelpers.GetString(entry, "message"); message != "" {
			messages = append(messages, message)
		}
		rawTools, _ := entry["tools"].([]any)
		for _, rawTool := range rawTools {
			tool, ok := rawTool.(map[string]any)
			if !ok {
				continue
			}
			value, objDiags := types.ObjectValue(armingToolAttrTypes, map[string]attr.Value{
				"class":     types.StringValue(class),
				"tool_name": types.StringValue(tfhelpers.GetString(tool, "tool_name")),
				"agent_id":  types.StringValue(tfhelpers.GetString(tool, "agent_id")),
				"scope":     types.StringValue(tfhelpers.GetString(tool, "scope")),
			})
			diags.Append(objDiags...)
			tools = append(tools, value)
		}
	}
	var afterTools, afterClass []string
	if rule, ok := out["rule"].(map[string]any); ok {
		afterTools = tfhelpers.GetStringSlice(rule, "after_tools")
		afterClass = tfhelpers.GetStringSlice(rule, "after_class")
	}
	toolList, listDiags := types.ListValue(types.ObjectType{AttrTypes: armingToolAttrTypes}, tools)
	diags.Append(listDiags...)
	id := d.tenantID
	if policyID != "" {
		id = d.tenantID + "/" + environment + "/" + policyID
	}
	state := policyArmingToolsDataModel{
		ID:                               types.StringValue(id),
		TenantID:                         types.StringValue(d.tenantID),
		Classes:                          armingStringList(listed),
		PolicyID:                         config.PolicyID,
		Environment:                      config.Environment,
		Tools:                            toolList,
		RuleAfterTools:                   armingStringList(afterTools),
		RuleAfterClass:                   armingStringList(afterClass),
		AppliesWithinSeconds:             types.Int64Value(tfhelpers.GetInt64(out, "applies_within_seconds")),
		AppliesWithinSecondsDuringOutage: types.Int64Value(tfhelpers.GetInt64(out, "applies_within_seconds_during_store_outage")),
		Messages:                         armingStringList(messages),
	}
	return state, diags
}

func armingStringList(values []string) types.List {
	elements := make([]attr.Value, 0, len(values))
	for _, value := range values {
		elements = append(elements, types.StringValue(value))
	}
	return types.ListValueMust(types.StringType, elements)
}
