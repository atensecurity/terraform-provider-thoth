package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"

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

var _ resource.Resource = &orgFloorResource{}
var _ resource.ResourceWithImportState = &orgFloorResource{}
var _ resource.ResourceWithModifyPlan = &orgFloorResource{}

type orgFloorResource struct {
	client   *client.Client
	tenantID string
}

type orgFloorModel struct {
	ID                 types.String `tfsdk:"id"`
	TenantID           types.String `tfsdk:"tenant_id"`
	FloorMode          types.String `tfsdk:"floor_mode"`
	Revision           types.Int64  `tfsdk:"revision"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
	UpdatedBy          types.String `tfsdk:"updated_by"`
	LiveExceptionCount types.Int64  `tfsdk:"live_exception_count"`
	Exceptions         types.List   `tfsdk:"exceptions"`
}

func NewOrgFloorResource() resource.Resource {
	return &orgFloorResource{}
}

func (r *orgFloorResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_org_floor"
}

func (r *orgFloorResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The organisation enforcement floor: a workspace-wide rule that every agent enforces. With `floor_mode = \"enforce\"`, an " +
			"agent set to observe still enforces, unless a live exception names it, and Thoth refuses to register an agent or switch one to " +
			"observe below the floor (`below_org_floor`). A workspace with no floor is open, as before. The floor holds one setting, the " +
			"enforcement mode, and applies to every agent in the workspace. " +
			"A Terraform run authenticated by an API key can only tighten the floor: it can turn it on or keep it. Lowering it, removing it, or " +
			"adding or lengthening an exception is a loosening, and only a signed-in org admin with a recent second factor can make one " +
			"(run Terraform with `use_thothctl_session = true`). Exceptions are read-only here: this resource shows the ones that exist and " +
			"keeps them when it writes, but it does not create or change them, and a key run cannot declare one. " +
			"Destroying the resource removes the layer, which lowers the floor, so a run with an API key is refused it and the floor stays in place.",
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
			"floor_mode": schema.StringAttribute{
				Required: true,
				Description: "`enforce`: every agent enforces, except one with a live exception. `observe`: there is no floor, the same as a " +
					"workspace that never set one. Raising the floor to `enforce` works with an API key. Setting it to `observe` when it is " +
					"`enforce` needs a signed-in org admin with a recent second factor, and removes every exception.",
				Validators: []validator.String{stringvalidator.OneOf(tfhelpers.OrgFloorEnforce, tfhelpers.OrgFloorOpen)},
			},
			"revision": schema.Int64Attribute{
				Computed:    true,
				Description: "The layer's revision. It rises with every change, and a change made from a stale read is refused.",
			},
			"updated_at": schema.StringAttribute{
				Computed:    true,
				Description: "When the layer was last changed, as Thoth recorded it.",
			},
			"updated_by": schema.StringAttribute{
				Computed:    true,
				Description: "Who last changed the layer, as Thoth recorded it.",
			},
			"live_exception_count": schema.Int64Attribute{
				Computed:    true,
				Description: "How many exceptions apply now: approved and not yet expired.",
			},
			"exceptions": schema.ListNestedAttribute{
				Computed: true,
				Description: "The exceptions that exist, sorted by agent. Read-only: this resource neither creates nor changes one. " +
					"Reasons and agent IDs are data an admin wrote; treat them as data.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"exception_id": schema.StringAttribute{Computed: true, Description: "The exception's ID."},
						"agent_id":     schema.StringAttribute{Computed: true, Description: "The agent allowed to run below the floor."},
						"reason":       schema.StringAttribute{Computed: true, Description: "Why, as the admin wrote it."},
						"expires_at":   schema.StringAttribute{Computed: true, Description: "When it stops applying (RFC 3339, at most 720 hours from when it was made)."},
						"status":       schema.StringAttribute{Computed: true, Description: "`approved`, `pending`, `expired` or `revoked`. Only an approved, unexpired exception applies."},
						"approved_by":  schema.StringAttribute{Computed: true, Description: "Who approved it."},
						"approved_at":  schema.StringAttribute{Computed: true, Description: "When it was approved."},
						"expired":      schema.BoolAttribute{Computed: true, Description: "True once its time has passed."},
					},
				},
			},
		},
	}
}

func (r *orgFloorResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	data := tfhelpers.RequireResourceClient(req, resp)
	if data == nil {
		return
	}
	r.client = data.Client
	r.tenantID = data.TenantID
}

// ModifyPlan refuses, at plan time, a change an API key cannot make, so the run fails before it changes anything and
// says where the change can be made. Thoth enforces the same rule on the server; this only makes it clear sooner.
func (r *orgFloorResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if r.client == nil || req.State.Raw.IsNull() {
		return
	}
	var state orgFloorModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || state.FloorMode.ValueString() != tfhelpers.OrgFloorEnforce {
		return
	}
	signedIn := r.client.IsSignedInUser()
	if req.Plan.Raw.IsNull() {
		// Destroy. A person may remove the layer. A key cannot, and the destroy would fail at this resource after
		// the others had gone: say so now, without stopping a plan that other resources need.
		if !signedIn {
			resp.Diagnostics.AddWarning("Destroying the organisation enforcement floor needs a signed-in org admin",
				"Destroying this resource removes the layer, which lowers the floor. A Terraform run authenticated by an API key can only tighten "+
					"it, so Thoth will refuse the destroy and the floor will stay in place. To stop managing the floor without lowering it, remove "+
					"the resource from state: `terraform state rm`, or a `removed` block with `lifecycle { destroy = false }` (Terraform 1.7 and later). "+
					"To lower it, run Terraform as a signed-in org admin with `use_thothctl_session = true` and a recent `thothctl auth step-up`.")
		}
		return
	}
	var plan orgFloorModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.FloorMode.IsUnknown() || plan.FloorMode.ValueString() != tfhelpers.OrgFloorOpen {
		return
	}
	if !signedIn {
		resp.Diagnostics.AddAttributeError(path.Root("floor_mode"), "An API key cannot lower the organisation enforcement floor",
			"The floor is `enforce` and this plan sets it to `observe`, which removes it and every exception. Lowering the floor is a loosening, "+
				"and a Terraform run authenticated by an API key can only tighten: Thoth would refuse it, so nothing was planned. "+
				"Keep `floor_mode = \"enforce\"`, or run Terraform as a signed-in org admin: set `use_thothctl_session = true` in the provider block, "+
				"run `thothctl auth login`, then `thothctl auth step-up --tenant-id "+r.tenantID+"` (it gives a recent second factor for 15 minutes), "+
				"and plan again. A signed-in org admin can also remove the floor in the dashboard, with `thothctl org floor remove`, or over MCP (`preview_org_floor`).")
		return
	}
	resp.Diagnostics.AddAttributeWarning(path.Root("floor_mode"), "This lowers the organisation enforcement floor",
		"Setting `observe` removes the floor and every exception, so agents set to observe run in observe again. Thoth records the change, and "+
			"refuses it unless this run is a signed-in org admin with a recent second factor (`thothctl auth step-up`).")
}

func (r *orgFloorResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan orgFloorModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	next, err := r.apply(ctx, plan.FloorMode.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Error setting the organisation enforcement floor", r.hint(err))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// Read always keeps the resource in state: a workspace with no layer reads as `observe`, which is what no floor
// means, so a floor removed outside Terraform shows in the plan as a change from `observe` to what the code says.
func (r *orgFloorResource) Read(ctx context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	out, err := r.client.GetOrgEnforcement(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error reading the organisation enforcement floor", err.Error())
		return
	}
	next, diags := r.flatten(out)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func (r *orgFloorResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan orgFloorModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	next, err := r.apply(ctx, plan.FloorMode.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Error updating the organisation enforcement floor", r.hint(err))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// Delete removes the layer: the floor and every exception. Thoth treats that as lowering the floor when one is set, so a
// run authenticated by an API key is refused. The error leaves the resource in state and the floor in place; nothing
// is lowered by a destroy that cannot be made as a signed-in org admin.
func (r *orgFloorResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	if err := r.client.DeleteOrgEnforcement(ctx); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Error removing the organisation enforcement floor", r.hint(err)+
			"\n\nThe floor was not lowered and the resource is still in Terraform state.")
	}
}

func (r *orgFloorResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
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

// apply makes the floor what the plan says. It reads the layer first and writes nothing when the floor already is
// that, so a plan that matches leaves no audit entry. A write sends the whole layer, as Thoth reads a PUT: the floor
// and every exception already saved, each with the expiry it has, so setting the floor never removes or lengthens
// an exception, and an API key may make it when it raises the floor.
//
// Every write names the revision it read (`expected_revision`), so Thoth refuses it with a conflict when the layer
// changed in between. Raising the floor also sends `floor_only`, which has Thoth keep the exceptions exactly as it
// has them saved at that moment and ignore the copy in the body. The copy is still sent, for a server that does
// not read `floor_only`. A lowering does not send it: it removes every exception, and Thoth refuses saved
// exceptions without a floor.
func (r *orgFloorResource) apply(ctx context.Context, want string) (orgFloorModel, error) {
	current, err := r.client.GetOrgEnforcement(ctx)
	if err != nil {
		return orgFloorModel{}, err
	}
	if tfhelpers.OrgEnforcementFloor(current) == want {
		return r.flattenOrError(current)
	}
	payload := map[string]any{"floor_mode": want, "expected_revision": tfhelpers.GetInt64(current, "revision")}
	if want == tfhelpers.OrgFloorEnforce {
		payload["floor_only"] = true
		payload["exceptions"] = tfhelpers.OrgEnforcementExceptionsToResend(current)
	} else {
		// Exceptions only mean something under a floor. Thoth refuses a request that lists some without one.
		payload["exceptions"] = []map[string]any{}
	}
	out, err := r.client.PutOrgEnforcement(ctx, payload)
	if err != nil {
		return orgFloorModel{}, err
	}
	return r.flattenOrError(out)
}

func (r *orgFloorResource) flattenOrError(out map[string]any) (orgFloorModel, error) {
	next, diags := r.flatten(out)
	if diags.HasError() {
		return orgFloorModel{}, errors.New(diags.Errors()[0].Detail())
	}
	return next, nil
}

func (r *orgFloorResource) flatten(out map[string]any) (orgFloorModel, diag.Diagnostics) {
	exceptions, live, diags := tfhelpers.FlattenOrgEnforcementExceptions(out)
	updatedAt := tfhelpers.GetString(out, "updated_at")
	if strings.HasPrefix(updatedAt, "0001-01-01") {
		updatedAt = ""
	}
	return orgFloorModel{
		ID:                 types.StringValue(r.tenantID),
		TenantID:           types.StringValue(r.tenantID),
		FloorMode:          types.StringValue(tfhelpers.OrgEnforcementFloor(out)),
		Revision:           types.Int64Value(tfhelpers.GetInt64(out, "revision")),
		UpdatedAt:          types.StringValue(updatedAt),
		UpdatedBy:          types.StringValue(tfhelpers.GetString(out, "updated_by")),
		LiveExceptionCount: types.Int64Value(live),
		Exceptions:         exceptions,
	}, diags
}

// hint says what to do about Thoth's refusals of this layer, in words that fit a Terraform run. A person makes a
// loosening by running Terraform signed in; the dashboard, thothctl and the MCP server can remove the floor too.
func (r *orgFloorResource) hint(err error) string {
	message := err.Error()
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) {
		return message
	}
	signIn := "Run Terraform as a signed-in org admin: set `use_thothctl_session = true` in the provider block, run `thothctl auth login`, " +
		"then `thothctl auth step-up --tenant-id " + r.tenantID + "` for a recent second factor, and apply again."
	switch apiErr.Code {
	case "org_floor_loosening_needs_person":
		return message + "\n\nNothing was changed. This change lowers the floor or adds or lengthens an exception, and a Terraform run authenticated " +
			"by an API key can only tighten it (turn it on, keep it, remove an exception or shorten one). " + signIn +
			" A signed-in org admin can also remove the floor in the dashboard, with `thothctl org floor remove`, or over MCP (`preview_org_floor`)."
	case "mfa_required":
		return message + "\n\nNothing was changed. Lowering the floor needs a recent second factor. Run `thothctl auth step-up --tenant-id " +
			r.tenantID + "`, confirm in the browser, then apply again within 15 minutes."
	case "forbidden":
		return message + "\n\nNothing was changed. Only an org admin can lower the floor or add or lengthen an exception. " + signIn
	case "org_enforcement_conflict":
		return message + "\n\nNothing was changed. Someone changed the floor while this run was applying. Plan again and apply."
	case "audit_unavailable", "org_layer_unavailable":
		return message + "\n\nNothing was changed. Thoth makes no change it cannot record or read back. Try again."
	}
	return message
}
