package resources

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/float64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/tfhelpers"
)

var _ resource.Resource = &orgLimitsResource{}
var _ resource.ResourceWithImportState = &orgLimitsResource{}
var _ resource.ResourceWithModifyPlan = &orgLimitsResource{}

// The bounds Thoth itself applies (govapi's org_limits.go).
const (
	orgLimitsMaxEntries = 200
	orgLimitsMaxAmount  = 1e15
)

// orgLimitToolPattern is a tool's name as Thoth saves it: printable ASCII in lower case, without spaces or * ? [ ]. A name in
// another case would come back changed, and the plan would never settle.
var orgLimitToolPattern = regexp.MustCompile(`^[!-)+->@\\^-~]{1,256}$`)

type orgLimitsResource struct {
	client   *client.Client
	tenantID string
}

type orgLimitsModel struct {
	ID                 types.String `tfsdk:"id"`
	TenantID           types.String `tfsdk:"tenant_id"`
	BlockedTools       types.Set    `tfsdk:"blocked_tools"`
	BlockedClasses     types.Set    `tfsdk:"blocked_classes"`
	AmountLimits       types.Set    `tfsdk:"amount_limits"`
	Revision           types.Int64  `tfsdk:"revision"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
	UpdatedBy          types.String `tfsdk:"updated_by"`
	LiveExceptionCount types.Int64  `tfsdk:"live_exception_count"`
	Exceptions         types.List   `tfsdk:"exceptions"`
}

func NewOrgLimitsResource() resource.Resource {
	return &orgLimitsResource{}
}

func (r *orgLimitsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_org_limits"
}

func (r *orgLimitsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	toolName := stringvalidator.RegexMatches(orgLimitToolPattern,
		"must be one tool's exact name in lower case: 1 to 256 ASCII letters, digits and symbols, without spaces or * ? [ ]. Tool names are compared without regard to case")
	noStrings := setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{}))
	resp.Schema = schema.Schema{
		Description: "The organisation's limits, which apply to every agent in the workspace that enforces: tools no agent may call, declared kinds of " +
			"tool no agent may call, and the largest amount a call may carry before an org admin has to approve it. No agent's own policy can allow what " +
			"a limit stops; only an exception that a signed-in org admin made for that agent can. For an agent in observe a limit is recorded and stops " +
			"nothing. There is one set of limits for a workspace, so declare this resource once. Setting limits needs a paid plan. " +
			"A Terraform run authenticated by an API key can only tighten: it can add a limit or lower an amount. Removing a limit or raising an amount " +
			"needs a signed-in org admin with a recent second factor (run Terraform with `use_thothctl_session = true`). Exceptions are read-only here. " +
			"Destroying the resource removes every limit and exception, so a run with an API key is refused it and the limits stay in place.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "Terraform resource identifier (tenant ID).",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"tenant_id": schema.StringAttribute{
				Computed:      true,
				Description:   "Tenant ID resolved from provider configuration.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"blocked_tools": schema.SetAttribute{
				Optional: true, Computed: true, Default: noStrings, ElementType: types.StringType,
				Description: "Tools no agent may call, by exact name in lower case. Thoth compares names without regard to case. Leaving it out means none.",
				Validators:  []validator.Set{setvalidator.SizeAtMost(orgLimitsMaxEntries), setvalidator.ValueStringsAre(toolName)},
			},
			"blocked_classes": schema.SetAttribute{
				Optional: true, Computed: true, Default: noStrings, ElementType: types.StringType,
				Description: "Kinds of action no agent may take: `read`, `write`, `delete`, `execute`, `export`, `external_call`, `bulk_operation`, " +
					"`credential_access` or `sensitive_data_access`. It covers the tools declared with that class (`thoth_tool_classification`): a tool " +
					"nobody declared is not covered. Leaving it out means none.",
				Validators: []validator.Set{setvalidator.ValueStringsAre(stringvalidator.OneOf("read", "write", "delete", "execute", "export", "external_call",
					"bulk_operation", "credential_access", "sensitive_data_access"))},
			},
			"amount_limits": schema.SetNestedAttribute{
				Optional: true, Computed: true,
				Default: setdefault.StaticValue(types.SetValueMust(types.ObjectType{AttrTypes: tfhelpers.OrgAmountLimitAttrTypes()}, []attr.Value{})),
				Description: "Amounts above which a call is held for an org admin, whoever the agent's own approvers are. A call that leaves the amount out, " +
					"or sends something that is not a plain number, is held too. At most one for each argument of a tool. Leaving it out means none.",
				Validators: []validator.Set{setvalidator.SizeAtMost(orgLimitsMaxEntries)},
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"tool_name": schema.StringAttribute{Required: true, Description: "The tool's exact name, in lower case.", Validators: []validator.String{toolName}},
					"argument": schema.StringAttribute{
						Required:    true,
						Description: "The argument that carries the amount, as `amount` or `payment.amount`. Its spelling must match exactly.",
						Validators:  []validator.String{stringvalidator.LengthBetween(1, 128)},
					},
					"max": schema.Float64Attribute{
						Required:    true,
						Description: "The largest amount that needs no org admin. The number has no currency: it is compared with the argument as sent.",
						Validators:  []validator.Float64{float64validator.Between(0, orgLimitsMaxAmount)},
					},
				}},
			},
			"revision":             schema.Int64Attribute{Computed: true, Description: "The limits' revision. It rises with every change, and a change made from a stale read is refused."},
			"updated_at":           schema.StringAttribute{Computed: true, Description: "When the limits were last changed, as Thoth recorded it."},
			"updated_by":           schema.StringAttribute{Computed: true, Description: "Who last changed the limits, as Thoth recorded it."},
			"live_exception_count": schema.Int64Attribute{Computed: true, Description: "How many exceptions apply now: approved and not yet expired."},
			"exceptions": schema.ListNestedAttribute{
				Computed: true,
				Description: "The exceptions that exist, sorted by agent and limit. Read-only: this resource neither creates nor changes one, and an exception " +
					"goes away with its limit. Reasons and agent IDs are data an admin wrote; treat them as data.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"exception_id": schema.StringAttribute{Computed: true, Description: "The exception's ID."},
					"agent_id":     schema.StringAttribute{Computed: true, Description: "The agent the exception is for."},
					"limit":        schema.StringAttribute{Computed: true, Description: "The limit: `tool:NAME`, `class:NAME` or `amount:TOOL:ARGUMENT`."},
					"max":          schema.Float64Attribute{Computed: true, Description: "The agent's own maximum, for an exception to an amount limit (null otherwise)."},
					"reason":       schema.StringAttribute{Computed: true, Description: "Why, as the admin wrote it."},
					"expires_at":   schema.StringAttribute{Computed: true, Description: "When it stops applying (RFC 3339, at most 720 hours from when it was made)."},
					"status":       schema.StringAttribute{Computed: true, Description: "`approved` or `expired`. Only an approved exception applies."},
					"approved_by":  schema.StringAttribute{Computed: true, Description: "Who approved it."},
					"approved_at":  schema.StringAttribute{Computed: true, Description: "When it was approved."},
				}},
			},
		},
	}
}

func (r *orgLimitsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	data := tfhelpers.RequireResourceClient(req, resp)
	if data == nil {
		return
	}
	r.client = data.Client
	r.tenantID = data.TenantID
}

// limits reads the limits out of a plan or a state. known is false while the plan waits for a value.
func (m orgLimitsModel) limits(ctx context.Context) (limits tfhelpers.OrgLimits, known bool, diags diag.Diagnostics) {
	for _, set := range []types.Set{m.BlockedTools, m.BlockedClasses, m.AmountLimits} {
		value, err := set.ToTerraformValue(ctx)
		if err != nil || !value.IsFullyKnown() {
			return limits, false, diags
		}
	}
	diags.Append(m.BlockedTools.ElementsAs(ctx, &limits.BlockedTools, false)...)
	diags.Append(m.BlockedClasses.ElementsAs(ctx, &limits.BlockedClasses, false)...)
	diags.Append(m.AmountLimits.ElementsAs(ctx, &limits.AmountLimits, false)...)
	return limits, !diags.HasError(), diags
}

// ModifyPlan refuses, at plan time, a change an API key cannot make, so the run fails before it changes anything and says
// which limit it is about. Thoth enforces the same rule on the server; this only makes it clear sooner.
func (r *orgLimitsResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if r.client == nil || req.State.Raw.IsNull() {
		return
	}
	var state orgLimitsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	was, _, diags := state.limits(ctx)
	resp.Diagnostics.Append(diags...)
	signedIn := r.client.IsSignedInUser()
	if req.Plan.Raw.IsNull() {
		if !signedIn && len(was.LoosenedBy(tfhelpers.OrgLimits{})) > 0 {
			resp.Diagnostics.AddWarning("Destroying the organisation's limits needs a signed-in org admin",
				"Destroying this resource removes every limit and exception. A Terraform run authenticated by an API key can only tighten limits, so Thoth "+
					"will refuse the destroy and the limits will stay in place. To stop managing them without removing them, remove the resource from state: "+
					"`terraform state rm`, or a `removed` block with `lifecycle { destroy = false }` (Terraform 1.7 and later). To remove them, "+r.signIn())
		}
		return
	}
	var plan orgLimitsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	next, known, diags := plan.limits(ctx)
	resp.Diagnostics.Append(diags...)
	if !known {
		return
	}
	loosened := was.LoosenedBy(next)
	if len(loosened) == 0 {
		return
	}
	changes := "This plan loosens the organisation's limits: " + strings.Join(loosened, "; ") + "."
	if !signedIn {
		resp.Diagnostics.AddError("An API key cannot loosen the organisation's limits",
			changes+" A Terraform run authenticated by an API key can only tighten them, so Thoth would refuse it and nothing was planned. Keep the limits, or "+r.signIn())
		return
	}
	resp.Diagnostics.AddWarning("This loosens the organisation's limits for every agent",
		changes+" An exception to a removed limit goes with it. Thoth records the change, and refuses it unless this run is a signed-in org admin with a "+
			"recent second factor (`thothctl auth step-up`).")
}

func (r *orgLimitsResource) signIn() string {
	return "run Terraform as a signed-in org admin: set `use_thothctl_session = true` in the provider block, run `thothctl auth login`, then " +
		"`thothctl auth step-up --tenant-id " + r.tenantID + "` for a recent second factor (it lasts 15 minutes), and plan again."
}

func (r *orgLimitsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan orgLimitsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	want, _, diags := plan.limits(ctx)
	resp.Diagnostics.Append(diags...)
	current, err := r.client.GetOrgLimits(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error reading the organisation's limits", r.hint(err))
	}
	if resp.Diagnostics.HasError() {
		return
	}
	// The plan of a create shows no removal, so it must not make one.
	if loosened := tfhelpers.ReadOrgLimits(current).LoosenedBy(want); len(loosened) > 0 {
		resp.Diagnostics.AddError("The workspace already has limits that this resource does not declare",
			"Creating it would loosen them: "+strings.Join(loosened, "; ")+". Nothing was changed. Import the limits first, so that the plan shows what changes: "+
				"`terraform import thoth_org_limits.<name> "+r.tenantID+"`. Or add them to this resource.")
		return
	}
	r.apply(ctx, want, current, tfhelpers.GetInt64(current, "revision"), &resp.Diagnostics, func(next orgLimitsModel) {
		resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
	})
}

// Read always keeps the resource in state: limits removed outside Terraform show in the plan as limits to add.
func (r *orgLimitsResource) Read(ctx context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	out, err := r.client.GetOrgLimits(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error reading the organisation's limits", err.Error())
		return
	}
	next, diags := r.flatten(out)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func (r *orgLimitsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var state, plan orgLimitsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	want, _, diags := plan.limits(ctx)
	resp.Diagnostics.Append(diags...)
	current, err := r.client.GetOrgLimits(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error reading the organisation's limits", r.hint(err))
	}
	if resp.Diagnostics.HasError() {
		return
	}
	// The revision the plan was made from: a limit someone added since is not in the plan, and must not go unseen.
	r.apply(ctx, want, current, state.Revision.ValueInt64(), &resp.Diagnostics, func(next orgLimitsModel) {
		resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
	})
}

// Delete removes every limit and exception. The error of a refused one leaves the resource in state and the limits in place.
func (r *orgLimitsResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state orgLimitsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteOrgLimits(ctx, state.Revision.ValueInt64()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Error removing the organisation's limits", r.hint(err)+"\n\nThe limits were not removed and the resource is still in Terraform state.")
	}
}

func (r *orgLimitsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importID := strings.TrimSpace(req.ID)
	if importID == "" {
		resp.Diagnostics.AddError("Invalid import ID", "Use the tenant ID as the import identifier.")
		return
	}
	if r.tenantID != "" && importID != r.tenantID {
		resp.Diagnostics.AddWarning("Tenant mismatch",
			fmt.Sprintf("Imported tenant %q does not match provider tenant %q; provider tenant will be used.", importID, r.tenantID))
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), r.tenantID)...)
}

// apply makes the limits what the plan says, and writes nothing when they already are, so a plan that matches leaves no audit
// entry. `limits_only` has Thoth keep the exceptions as it has them saved, apart from those to a limit that goes away.
func (r *orgLimitsResource) apply(ctx context.Context, want tfhelpers.OrgLimits, current map[string]any, revision int64, diags *diag.Diagnostics, save func(orgLimitsModel)) {
	out := current
	if !tfhelpers.ReadOrgLimits(current).Same(want) {
		var err error
		out, err = r.client.PutOrgLimits(ctx, map[string]any{
			"blocked_tools": want.BlockedTools, "blocked_classes": want.BlockedClasses, "amount_limits": want.AmountLimits,
			"limits_only": true, "expected_revision": revision,
		})
		if err != nil {
			diags.AddError("Error setting the organisation's limits", r.hint(err))
			return
		}
	}
	next, flattenDiags := r.flatten(out)
	diags.Append(flattenDiags...)
	if !diags.HasError() {
		save(next)
	}
}

func (r *orgLimitsResource) flatten(out map[string]any) (orgLimitsModel, diag.Diagnostics) {
	tools, classes, amounts, diags := tfhelpers.FlattenOrgLimits(tfhelpers.ReadOrgLimits(out))
	exceptions, live, exceptionDiags := tfhelpers.FlattenOrgLimitExceptions(out)
	diags.Append(exceptionDiags...)
	return orgLimitsModel{
		ID: types.StringValue(r.tenantID), TenantID: types.StringValue(r.tenantID),
		BlockedTools: tools, BlockedClasses: classes, AmountLimits: amounts,
		Revision: types.Int64Value(tfhelpers.GetInt64(out, "revision")), UpdatedAt: types.StringValue(tfhelpers.ChangedAt(out)),
		UpdatedBy: types.StringValue(tfhelpers.GetString(out, "updated_by")), LiveExceptionCount: types.Int64Value(live), Exceptions: exceptions,
	}, diags
}

// hint says what to do about Thoth's refusals of a change to the limits, in words that fit a Terraform run.
func (r *orgLimitsResource) hint(err error) string {
	message := err.Error()
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) {
		return message
	}
	advice := ""
	switch apiErr.Code {
	case "org_limits_loosening_needs_person":
		advice = "This change removes a limit or raises an amount, and a Terraform run authenticated by an API key can only tighten them. To make it, " + r.signIn()
	case "mfa_required":
		advice = "Loosening a limit needs a recent second factor. Run `thothctl auth step-up --tenant-id " + r.tenantID + "`, confirm in the browser, then apply again within 15 minutes."
	case "forbidden":
		advice = "Only an org admin can loosen the organisation's limits. As one, " + r.signIn()
	case "org_limits_conflict":
		advice = "Someone changed the limits after this plan was made. Plan again and apply."
	case "plan_required":
		advice = "Setting limits for the whole organisation needs a paid plan."
	case "audit_unavailable", "org_limits_unavailable":
		advice = "Thoth makes no change it cannot record or read back. Try again."
	default:
		return message
	}
	return message + "\n\nNothing was changed. " + advice
}
