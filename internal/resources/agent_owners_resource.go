package resources

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/tfhelpers"
)

var _ resource.Resource = &agentOwnersResource{}
var _ resource.ResourceWithImportState = &agentOwnersResource{}

type agentOwnersResource struct {
	client *client.Client
}

type agentOwnersModel struct {
	ID       types.String `tfsdk:"id"`
	AgentID  types.String `tfsdk:"agent_id"`
	UserIDs  types.Set    `tfsdk:"user_ids"`
	Revision types.Int64  `tfsdk:"revision"`
}

func NewAgentOwnersResource() resource.Resource { return &agentOwnersResource{} }

func (r *agentOwnersResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_owners"
}

func (r *agentOwnersResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The people who own one agent. An owner sees the agent, may quarantine it, and never approves its held " +
			"actions. The owners are chosen by a signed-in organization admin with recent MFA, so the provider must use " +
			"`use_thothctl_session` (or an admin bearer token); API keys are refused. Part of the Enterprise plan. " +
			"Destroying this resource leaves the agent without owners, and people who were its owners can approve its held " +
			"actions again if they are approvers.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true, Description: "Terraform resource identifier (the agent ID).",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"agent_id": schema.StringAttribute{
				Required: true, Description: "The agent. It must be registered already, for example with `thoth_agent`.",
				Validators:    []validator.String{stringvalidator.LengthAtLeast(1)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"user_ids": schema.SetAttribute{
				ElementType: types.StringType,
				Required:    true,
				Description: "WorkOS user IDs (such as user_01H...) of every owner the agent should have, at most 20. Each must be a verified, active member of the organization.",
				Validators: []validator.Set{setvalidator.SizeAtMost(20), setvalidator.ValueStringsAre(
					stringvalidator.RegexMatches(workosUserIDPattern, "must be a WorkOS user ID, such as user_01H..."))},
			},
			"revision": schema.Int64Attribute{Computed: true, Description: "How many times the owners have been saved. A save names the revision the plan was made against, so a change made elsewhere since then is refused rather than overwritten."},
		},
	}
}

func (r *agentOwnersResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := tfhelpers.RequireResourceClient(req, resp); data != nil {
		r.client = data.Client
	}
}

func (r *agentOwnersResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan agentOwnersModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !requirePerson(r.client, &resp.Diagnostics) {
		return
	}
	var wanted []string
	resp.Diagnostics.Append(plan.UserIDs.ElementsAs(ctx, &wanted, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	current, err := r.client.AgentOwners(ctx, plan.AgentID.ValueString())
	if err != nil {
		explainAgentOwners(&resp.Diagnostics, err)
		return
	}
	// The plan could not show owners Terraform has never read, so a create does not remove any.
	var lost []string
	for _, id := range agentOwnerIDs(current) {
		if !slices.Contains(wanted, id) {
			lost = append(lost, id)
		}
	}
	if len(lost) > 0 {
		resp.Diagnostics.AddAttributeError(path.Root("user_ids"), "The agent already has owners",
			"This would remove "+strings.Join(lost, ", ")+". Add them to user_ids, or bring the owners into state with "+
				"`terraform import` (the import ID is the agent ID) and plan again to see who leaves.")
		return
	}
	r.save(ctx, plan, tfhelpers.GetInt64(current, "revision"), &resp.Diagnostics, func(m agentOwnersModel) diag.Diagnostics { return resp.State.Set(ctx, &m) })
}

func (r *agentOwnersResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state agentOwnersModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !requirePerson(r.client, &resp.Diagnostics) {
		return
	}
	r.save(ctx, plan, state.Revision.ValueInt64(), &resp.Diagnostics, func(m agentOwnersModel) diag.Diagnostics { return resp.State.Set(ctx, &m) })
}

func (r *agentOwnersResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state agentOwnersModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	current, err := r.client.AgentOwners(ctx, state.AgentID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading the agent's owners", err.Error())
		return
	}
	next, diags := flattenAgentOwners(ctx, state.AgentID.ValueString(), current)
	resp.Diagnostics.Append(diags...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func (r *agentOwnersResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state agentOwnersModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !requirePerson(r.client, &resp.Diagnostics) {
		return
	}
	if _, err := r.client.SetAgentOwners(ctx, state.AgentID.ValueString(), state.Revision.ValueInt64(), nil); err != nil && !client.IsNotFound(err) {
		explainAgentOwners(&resp.Diagnostics, err)
	}
}

func (r *agentOwnersResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("agent_id"), req, resp)
}

// save replaces the owners with the plan's, against the revision the plan was made from.
func (r *agentOwnersResource) save(ctx context.Context, plan agentOwnersModel, revision int64, diags *diag.Diagnostics, set func(agentOwnersModel) diag.Diagnostics) {
	var ids []string
	diags.Append(plan.UserIDs.ElementsAs(ctx, &ids, false)...)
	if diags.HasError() {
		return
	}
	slices.Sort(ids)
	saved, err := r.client.SetAgentOwners(ctx, plan.AgentID.ValueString(), revision, ids)
	if err != nil {
		explainAgentOwners(diags, err)
		return
	}
	next, d := flattenAgentOwners(ctx, plan.AgentID.ValueString(), saved)
	diags.Append(d...)
	diags.Append(set(next)...)
}

func agentOwnerIDs(list map[string]any) []string {
	ids := []string{}
	owners, _ := list["owners"].([]any)
	for _, item := range owners {
		if owner, ok := item.(map[string]any); ok {
			ids = append(ids, tfhelpers.GetString(owner, "user_id"))
		}
	}
	return ids
}

func flattenAgentOwners(ctx context.Context, agentID string, list map[string]any) (agentOwnersModel, diag.Diagnostics) {
	ids, diags := types.SetValueFrom(ctx, types.StringType, agentOwnerIDs(list))
	return agentOwnersModel{ID: types.StringValue(agentID), AgentID: types.StringValue(agentID), UserIDs: ids, Revision: types.Int64Value(tfhelpers.GetInt64(list, "revision"))}, diags
}

func explainAgentOwners(diags *diag.Diagnostics, err error) {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		switch {
		case apiErr.StatusCode == http.StatusNotFound:
			diags.AddAttributeError(path.Root("agent_id"), "The agent isn't registered",
				"Only a registered agent has owners. Register it first, for example with thoth_agent. A platform older than this feature answers the same. "+err.Error())
			return
		case apiErr.StatusCode == http.StatusConflict:
			diags.AddError("The agent's owners changed since the plan",
				"Someone else saved them, so nothing was overwritten. Run the plan again to see the current owners.")
			return
		case apiErr.StatusCode == http.StatusUnprocessableEntity:
			diags.AddAttributeError(path.Root("user_ids"), "Cannot name these owners",
				"Each must be a verified, active member of the organization. "+err.Error())
			return
		case apiErr.Code == "plan_required":
			diags.AddError("Agent owners need the Enterprise plan", err.Error())
			return
		}
	}
	diags.AddError("Error setting the agent's owners", err.Error())
}
