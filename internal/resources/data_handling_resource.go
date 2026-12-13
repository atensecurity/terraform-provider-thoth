package resources

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/tfhelpers"
)

// Private defaults, matching Thoth's behavior for a workspace that has not chosen.
const (
	dataHandlingDefaultToolArguments = "hash"
	dataHandlingDefaultPrompts       = "drop"
)

// A scanner ruleset is identified by the lower-case sha256 hex of its contents.
var dataHandlingRulesetHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

var _ resource.Resource = &dataHandlingResource{}
var _ resource.ResourceWithImportState = &dataHandlingResource{}

type dataHandlingResource struct {
	client   *client.Client
	tenantID string
}

type dataHandlingModel struct {
	ID            types.String `tfsdk:"id"`
	TenantID      types.String `tfsdk:"tenant_id"`
	ToolArguments types.String `tfsdk:"tool_arguments"`
	Prompts       types.String `tfsdk:"prompts"`

	AcceptLocalScan              types.Bool `tfsdk:"accept_local_scan"`
	AcceptedScannerRulesetHashes types.List `tfsdk:"accepted_scanner_ruleset_hashes"`
	RequireClientFindings        types.Bool `tfsdk:"require_client_findings"`
	Locked                       types.Bool `tfsdk:"locked"`
}

func NewDataHandlingResource() resource.Resource {
	return &dataHandlingResource{}
}

func (r *dataHandlingResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_data_handling"
}

func (r *dataHandlingResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "What Thoth keeps of your agents' tool arguments, prompts and tool output. " +
			"Applied when data reaches Thoth, before it is queued or stored. Destroying this resource " +
			"returns the workspace to the private defaults: hashed arguments and no prompts. Run with an API key, " +
			"a change that loosens anything (keeps more of arguments or prompts, relies on a client's local scan or " +
			"on more scanner rulesets, or stops requiring a scan) is not applied: Thoth holds it for a signed-in org " +
			"admin and the apply fails with the pending change's id. A change that only tightens applies at once.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "Terraform resource identifier (tenant ID).",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"tenant_id": schema.StringAttribute{
				Computed:    true,
				Description: "Tenant ID resolved from provider configuration.",
			},
			"tool_arguments": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(dataHandlingDefaultToolArguments),
				Description: "Tool arguments: `store` as sent, `hash` each value with a workspace-keyed HMAC " +
					"(argument names kept), `redact` each value to its type, or `drop`. Default `hash`.",
				Validators: []validator.String{stringvalidator.OneOf("store", "hash", "redact", "drop")},
			},
			"prompts": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(dataHandlingDefaultPrompts),
				Description: "Prompts, model output and tool results: `store`, `hash` the whole text with a " +
					"workspace-keyed HMAC, or `drop`. Default `drop`.",
				Validators: []validator.String{stringvalidator.OneOf("store", "hash", "drop")},
			},
			"accept_local_scan": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				Description: "Whether Thoth relies on what a client's local scan reports about the argument values it " +
					"withheld (`client_findings`). Even then a report is used only for the checks it says it ran, from a " +
					"scanner whose ruleset hash is in `accepted_scanner_ruleset_hashes`, and it can only add holds, never " +
					"remove one. The report is client-asserted. Default `false`.",
			},
			"accepted_scanner_ruleset_hashes": schema.ListAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(recipientEmptyList()),
				Description: "Scanner rulesets whose reports Thoth may rely on, as lower-case sha256 hex hashes (at most 20). " +
					"Has no effect unless `accept_local_scan` is true. Default: none.",
				Validators: []validator.List{
					listvalidator.SizeAtMost(20),
					listvalidator.UniqueValues(),
					listvalidator.ValueStringsAre(stringvalidator.RegexMatches(dataHandlingRulesetHashPattern, "must be 64 lowercase hexadecimal characters (sha256)")),
				},
			},
			"require_client_findings": schema.BoolAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
				Description: "Hold a client that withheld argument values and did not report what its local scan found for " +
					"a check that applies (reason `findings_missing`). In observe mode the hold is recorded, not applied. " +
					"Left out, the workspace's current value is kept: new trial workspaces start with `true`, and an older workspace that never set it has `false`. Turning it off with an API key waits for an admin's approval.",
			},
			"locked": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				Description: "Lock this workspace's data handling for protected health information. Locked, `tool_arguments` can " +
					"never be `store` and `prompts` can never be `store`, and the lock cannot be lifted through Terraform, " +
					"the API or the assistant: contact Aten support. Once the workspace is locked, keep `locked = true` in " +
					"your configuration; `terraform destroy` stops managing the setting and leaves it locked. A lock limits " +
					"what Thoth keeps; it does not detect or remove personal data in what a client sends. Default `false`.",
			},
		},
	}
}

func (r *dataHandlingResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	data := tfhelpers.RequireResourceClient(req, resp)
	if data == nil {
		return
	}
	r.client = data.Client
	r.tenantID = data.TenantID
}

func (r *dataHandlingResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan dataHandlingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	next, err := r.applyPlan(ctx, plan, &resp.Diagnostics)
	if err != nil {
		addDataHandlingError(&resp.Diagnostics, "Error setting data handling", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func (r *dataHandlingResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	out, err := r.client.GetDataHandling(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error reading data handling", err.Error())
		return
	}
	next := flattenDataHandling(out, r.tenantID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func (r *dataHandlingResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan dataHandlingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	next, err := r.applyPlan(ctx, plan, &resp.Diagnostics)
	if err != nil {
		addDataHandlingError(&resp.Diagnostics, "Error updating data handling", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// addDataHandlingError reports a failed apply. A change Thoth held for an
// admin's approval gets its own summary, so a CI log says plainly that nothing
// changed and which change waits.
func addDataHandlingError(diags *diag.Diagnostics, summary string, err error) {
	var pending *client.SettingsChangePendingError
	if errors.As(err, &pending) {
		diags.AddError("Data handling change awaits an admin's approval ("+pending.ChangeID+")", pending.Error())
		return
	}
	diags.AddError(summary, err.Error())
}

// Delete returns the workspace to the private defaults rather than leaving
// whatever Terraform last set. A locked workspace stays as it is: the lock
// cannot be lifted here, so Terraform only stops managing it.
// require_client_findings is left as it is: turning a protection off is not a
// default. Run with an API key, a restore that loosens is held for an admin's
// approval; Terraform stops managing the setting and says so.
func (r *dataHandlingResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var locked types.Bool
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("locked"), &locked)...)
	if locked.ValueBool() {
		resp.Diagnostics.AddWarning("Data handling stays locked",
			"This workspace's data handling is locked, and a lock cannot be lifted through Terraform. Terraform has stopped managing it; the settings are unchanged. Contact Aten support to lift the lock.")
		return
	}
	if _, err := r.client.UpdateDataHandling(ctx, dataHandlingDefaultToolArguments, dataHandlingDefaultPrompts, false, []string{}, nil, false); err != nil {
		var pending *client.SettingsChangePendingError
		if errors.As(err, &pending) {
			resp.Diagnostics.AddWarning("Restoring the default data handling awaits an admin's approval ("+pending.ChangeID+")",
				"Terraform has stopped managing data handling. "+pending.Error())
			return
		}
		resp.Diagnostics.AddError("Error restoring default data handling", err.Error())
	}
}

func (r *dataHandlingResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importID := strings.TrimSpace(req.ID)
	if importID == "" {
		resp.Diagnostics.AddError("Invalid import ID", "Use tenant ID as import identifier.")
		return
	}
	if r.tenantID != "" && importID != r.tenantID {
		resp.Diagnostics.AddWarning(
			"Tenant mismatch",
			fmt.Sprintf("Imported tenant %q does not match provider tenant %q; provider tenant will be used.", importID, r.tenantID),
		)
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), r.tenantID)...)
}

func (r *dataHandlingResource) applyPlan(ctx context.Context, plan dataHandlingModel, diags *diag.Diagnostics) (dataHandlingModel, error) {
	hashes := recipientListStrings(ctx, plan.AcceptedScannerRulesetHashes, diags)
	if diags.HasError() {
		return dataHandlingModel{}, fmt.Errorf("invalid accepted_scanner_ruleset_hashes")
	}
	// Unknown (left out of the configuration, nothing in state yet) keeps the workspace's value.
	var requireClientFindings *bool
	if !plan.RequireClientFindings.IsNull() && !plan.RequireClientFindings.IsUnknown() {
		value := plan.RequireClientFindings.ValueBool()
		requireClientFindings = &value
	}
	return r.apply(ctx, plan.ToolArguments.ValueString(), plan.Prompts.ValueString(), plan.AcceptLocalScan.ValueBool(), hashes, requireClientFindings, plan.Locked.ValueBool())
}

func (r *dataHandlingResource) apply(ctx context.Context, toolArguments, prompts string, acceptLocalScan bool, rulesetHashes []string, requireClientFindings *bool, locked bool) (dataHandlingModel, error) {
	out, err := r.client.UpdateDataHandling(ctx, toolArguments, prompts, acceptLocalScan, rulesetHashes, requireClientFindings, locked)
	if err != nil {
		return dataHandlingModel{}, err
	}
	// The request never sends locked = false, so a workspace that is already
	// locked would silently come back locked; say so rather than report a
	// state that differs from the plan.
	if !locked && responseBool(out, "locked") {
		return dataHandlingModel{}, fmt.Errorf("this workspace's data handling is locked and cannot be unlocked here; set locked = true in the configuration, or contact Aten support")
	}
	return flattenDataHandling(out, r.tenantID), nil
}

func flattenDataHandling(out map[string]any, tenantID string) dataHandlingModel {
	args := tfhelpers.GetString(out, "tool_arguments")
	if args == "" {
		args = dataHandlingDefaultToolArguments
	}
	prompts := tfhelpers.GetString(out, "prompts")
	if prompts == "" {
		prompts = dataHandlingDefaultPrompts
	}
	return dataHandlingModel{
		ID:            types.StringValue(tenantID),
		TenantID:      types.StringValue(tenantID),
		ToolArguments: types.StringValue(args),
		Prompts:       types.StringValue(prompts),

		AcceptLocalScan:              types.BoolValue(responseBool(out, "accept_local_scan")),
		AcceptedScannerRulesetHashes: recipientListFrom(out["accepted_scanner_ruleset_hashes"]),
		RequireClientFindings:        types.BoolValue(responseBool(out, "require_client_findings")),
		Locked:                       types.BoolValue(responseBool(out, "locked")),
	}
}

// responseBool reads a boolean field; a missing or mistyped one is false, as the server reads it.
func responseBool(out map[string]any, key string) bool {
	value, _ := out[key].(bool)
	return value
}
