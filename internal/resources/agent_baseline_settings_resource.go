package resources

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/tfhelpers"
)

// What accepting a baseline revision sets (the enforcer's accept transition): deviations are recorded and nothing
// is held or denied. Destroying this resource returns the agent there.
const (
	agentBaselineDefaultMode   = "observe"
	agentBaselineDefaultAction = "hold"
)

var _ resource.Resource = &agentBaselineSettingsResource{}
var _ resource.ResourceWithImportState = &agentBaselineSettingsResource{}

type agentBaselineSettingsResource struct {
	client *client.Client
}

type agentBaselineSettingsModel struct {
	ID               types.String `tfsdk:"id"`
	AgentID          types.String `tfsdk:"agent_id"`
	DeviationMode    types.String `tfsdk:"deviation_mode"`
	DeviationAction  types.String `tfsdk:"deviation_action"`
	BaselineState    types.String `tfsdk:"baseline_state"`
	AcceptedRevision types.Int64  `tfsdk:"accepted_revision"`
}

func NewAgentBaselineSettingsResource() resource.Resource {
	return &agentBaselineSettingsResource{}
}

func (r *agentBaselineSettingsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_baseline_settings"
}

func (r *agentBaselineSettingsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "What a deviation from an agent's accepted behavioural baseline does. This manages the deviation " +
			"settings only. Learning a baseline, reviewing it, and accepting or declining it are a person's steps and " +
			"are deliberately not attributes here: Thoth proposes, a signed-in org admin accepts, and an API key is " +
			"refused for accepting and declining. The settings can be set only once a baseline revision is accepted " +
			"(or during a drift review); before that, read the baseline with the `thoth_agent_baseline` data source " +
			"and apply this resource afterwards. It never changes the agent's own enforcement mode " +
			"(`thoth_agent_enforcement` does). Destroying this resource returns the agent to what accepting a " +
			"revision sets: `deviation_mode = \"observe\"` and `deviation_action = \"hold\"`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "Terraform resource identifier (agent ID).",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"agent_id": schema.StringAttribute{
				Required:      true,
				Description:   "The registered agent.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"deviation_mode": schema.StringAttribute{
				Required: true,
				Description: "What Thoth does when the agent leaves its accepted baseline: `off` does nothing, `observe` " +
					"records the deviation (default after accepting), `enforce` acts on it as `deviation_action` says.",
				Validators: []validator.String{stringvalidator.OneOf("off", "observe", "enforce")},
			},
			"deviation_action": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(agentBaselineDefaultAction),
				Description: "With `deviation_mode = \"enforce\"`, what a deviation does: `hold` the action for approval " +
					"(default) or `deny` it. Stored in every mode.",
				Validators: []validator.String{stringvalidator.OneOf("hold", "deny")},
			},
			"baseline_state": schema.StringAttribute{
				Computed: true,
				Description: "The baseline's state as last read: `off`, `learning`, `ready_to_review`, `proposed`, " +
					"`accepted`, `declined` or `drift_review`.",
			},
			"accepted_revision": schema.Int64Attribute{
				Computed:    true,
				Description: "The revision a person accepted (0 when none).",
			},
		},
	}
}

func (r *agentBaselineSettingsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := tfhelpers.RequireResourceClient(req, resp); data != nil {
		r.client = data.Client
	}
}

func (r *agentBaselineSettingsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan agentBaselineSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	next, err := r.apply(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("Error setting the baseline deviation settings", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func (r *agentBaselineSettingsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state agentBaselineSettingsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	next, found, enabled, err := r.read(ctx, state.AgentID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Error reading the baseline deviation settings", err.Error())
		return
	}
	if !found {
		resp.State.RemoveResource(ctx)
		return
	}
	if !enabled {
		resp.Diagnostics.AddWarning("The behavioural baseline is not enabled on this deployment",
			"Keeping the settings in state as they are; nothing was read.")
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// read returns the settings as the server holds them. found is false when the agent has no baseline record any
// more; enabled is false on a deployment without the baseline feature, where nothing was read.
func (r *agentBaselineSettingsResource) read(ctx context.Context, agentID string) (next agentBaselineSettingsModel, found, enabled bool, err error) {
	out, err := r.client.GetAgentBaseline(ctx, agentID)
	if client.IsNotFound(err) {
		return agentBaselineSettingsModel{}, false, true, nil
	}
	if err != nil {
		return agentBaselineSettingsModel{}, true, true, err
	}
	if !tfhelpers.BaselineEnabled(out) {
		return agentBaselineSettingsModel{}, true, false, nil
	}
	return flattenAgentBaselineSettings(out, agentID), true, true, nil
}

func (r *agentBaselineSettingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan agentBaselineSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	next, err := r.apply(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("Error updating the baseline deviation settings", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func (r *agentBaselineSettingsResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state agentBaselineSettingsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.reset(ctx, state.AgentID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error returning the deviation settings to observe and hold", err.Error())
	}
}

// reset returns the deviation settings to what accepting a revision sets. It writes nothing when the settings
// already are that, when the baseline is not accepted (it has none to reset), or when the agent is gone.
func (r *agentBaselineSettingsResource) reset(ctx context.Context, agentID string) error {
	out, err := r.client.GetAgentBaseline(ctx, agentID)
	if client.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !tfhelpers.BaselineEnabled(out) || !tfhelpers.BaselineAcceptsDeviationSettings(out) {
		return nil
	}
	view := tfhelpers.BaselineStateView(out)
	if tfhelpers.GetString(view, "deviation_mode") == agentBaselineDefaultMode && tfhelpers.GetString(view, "deviation_action") == agentBaselineDefaultAction {
		return nil
	}
	if _, err := r.client.SetAgentBaselineDeviation(ctx, agentID, agentBaselineDefaultMode, agentBaselineDefaultAction); err != nil && !client.IsNotFound(err) {
		return err
	}
	return nil
}

func (r *agentBaselineSettingsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	agentID := strings.TrimSpace(req.ID)
	if agentID == "" {
		resp.Diagnostics.AddError("Invalid import ID", "Use the agent ID as the import identifier.")
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), agentID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("agent_id"), agentID)...)
}

// apply sets the deviation settings. It reads the baseline first: a baseline that is not accepted cannot take
// them, and that is a person's step, so the error says so rather than relaying a bare refusal. Settings already in
// place are adopted without a write, so a plan that matches leaves no audit entry.
func (r *agentBaselineSettingsResource) apply(ctx context.Context, plan agentBaselineSettingsModel) (agentBaselineSettingsModel, error) {
	agentID := plan.AgentID.ValueString()
	mode, action := plan.DeviationMode.ValueString(), plan.DeviationAction.ValueString()
	if action == "" {
		action = agentBaselineDefaultAction
	}
	current, err := r.client.GetAgentBaseline(ctx, agentID)
	if err != nil {
		return agentBaselineSettingsModel{}, err
	}
	if !tfhelpers.BaselineEnabled(current) {
		return agentBaselineSettingsModel{}, fmt.Errorf("the behavioural baseline is not enabled on this deployment")
	}
	if !tfhelpers.BaselineAcceptsDeviationSettings(current) {
		return agentBaselineSettingsModel{}, fmt.Errorf(
			"the baseline of agent %q is %q: deviation settings can be set only once a person has accepted a revision "+
				"(or during a drift review). Accepting is a person's step and is not available from Terraform: review the "+
				"report with `thothctl agents baseline report --agent-id %s` and accept it there, on the agent page or "+
				"through the assistant, then apply again. Read the state with the thoth_agent_baseline data source",
			agentID, tfhelpers.BaselineStateName(current), agentID)
	}
	view := tfhelpers.BaselineStateView(current)
	if tfhelpers.GetString(view, "deviation_mode") != mode || tfhelpers.GetString(view, "deviation_action") != action {
		if _, err := r.client.SetAgentBaselineDeviation(ctx, agentID, mode, action); err != nil {
			return agentBaselineSettingsModel{}, err
		}
		current, err = r.client.GetAgentBaseline(ctx, agentID)
		if err != nil {
			return agentBaselineSettingsModel{}, err
		}
	}
	return flattenAgentBaselineSettings(current, agentID), nil
}

func flattenAgentBaselineSettings(out map[string]any, agentID string) agentBaselineSettingsModel {
	view := tfhelpers.BaselineStateView(out)
	mode := tfhelpers.GetString(view, "deviation_mode")
	if mode == "" {
		mode = "off"
	}
	action := tfhelpers.GetString(view, "deviation_action")
	if action == "" {
		action = agentBaselineDefaultAction
	}
	return agentBaselineSettingsModel{
		ID:               types.StringValue(agentID),
		AgentID:          types.StringValue(agentID),
		DeviationMode:    types.StringValue(mode),
		DeviationAction:  types.StringValue(action),
		BaselineState:    types.StringValue(tfhelpers.BaselineStateName(out)),
		AcceptedRevision: types.Int64Value(tfhelpers.GetInt64(view, "accepted_revision")),
	}
}
