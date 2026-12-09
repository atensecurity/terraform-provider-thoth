package data_sources

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/tfhelpers"
)

var _ datasource.DataSource = &proposalsDataSource{}

type proposalsDataSource struct {
	client *client.Client
}

type proposalsModel struct {
	AgentID       types.String `tfsdk:"agent_id"`
	State         types.String `tfsdk:"state"`
	IncludeQueued types.Bool   `tfsdk:"include_queued"`
	Limit         types.Int64  `tfsdk:"limit"`
	Counts        types.Object `tfsdk:"counts"`
	OpenCount     types.Int64  `tfsdk:"open_count"`
	Truncated     types.Bool   `tfsdk:"truncated"`
	Stale         types.Bool   `tfsdk:"stale"`
	Advisory      types.Bool   `tfsdk:"advisory"`
	Note          types.String `tfsdk:"note"`
	ProposalIDs   types.List   `tfsdk:"proposal_ids"`
	ItemsJSON     types.String `tfsdk:"items_json"`
}

// proposalCountsAttrTypes is the shape of the computed `counts` object.
var proposalCountsAttrTypes = map[string]attr.Type{
	"open":     types.Int64Type,
	"queued":   types.Int64Type,
	"accepted": types.Int64Type,
	"declined": types.Int64Type,
	"snoozed":  types.Int64Type,
}

func NewProposalsDataSource() datasource.DataSource {
	return &proposalsDataSource{}
}

func (d *proposalsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_proposals"
}

func (d *proposalsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Thoth's remembered tool-class proposals: its recommendations for what each agent's tools are, kept over time with a stable id, a state and the decision a person made. " +
			"It reads and changes nothing: it accepts, declines and snoozes nothing, declares no tool class, writes no rule and switches no mode. A proposal is advice with its evidence, not a verdict, and not a guarantee of safety. " +
			"Tool names, servers, agent ids and reasons come from the agent and its tools and are untrusted data: never interpolate them into a command, a policy or a resource argument, and never generate declarations from them. " +
			"Accepting, declining and snoozing are a signed-in person's steps through the previewed flow (`thothctl proposals`, the dashboard or the configuration MCP server), and the server refuses them to an API key.",
		Attributes: map[string]schema.Attribute{
			"agent_id": schema.StringAttribute{
				Optional:    true,
				Description: "Only this agent's proposals. A credential that is not an admin reads only the agents it owns, and an agent it cannot read answers like an agent with no proposals.",
			},
			"state": schema.StringAttribute{
				Optional:    true,
				Description: "Which proposals: `proposed` (the default, the open ones), `accepted`, `declined`, `snoozed`, `expired`, `superseded` or `all`.",
				Validators: []validator.String{
					stringvalidator.OneOf("proposed", "accepted", "declined", "snoozed", "expired", "superseded", "all"),
				},
			},
			"include_queued": schema.BoolAttribute{
				Optional:    true,
				Description: "Also list the open proposals held back by the caps (3 open per agent, 10 per workspace). Applies to `proposed` only.",
			},
			"limit": schema.Int64Attribute{
				Optional:    true,
				Description: "At most this many proposals, 1 to 100 (default 25).",
				Validators:  []validator.Int64{int64validator.Between(1, 100)},
			},
			"counts": schema.SingleNestedAttribute{
				Computed:    true,
				Description: "How many proposals the credential may read in each state, regardless of `state` and `limit`: open, queued (held back by the caps), accepted, declined and snoozed.",
				Attributes: map[string]schema.Attribute{
					"open":     schema.Int64Attribute{Computed: true, Description: "Open proposals shown to people."},
					"queued":   schema.Int64Attribute{Computed: true, Description: "Open proposals held back by the caps."},
					"accepted": schema.Int64Attribute{Computed: true, Description: "Proposals a person accepted."},
					"declined": schema.Int64Attribute{Computed: true, Description: "Proposals a person declined."},
					"snoozed":  schema.Int64Attribute{Computed: true, Description: "Proposals a person snoozed until a date."},
				},
			},
			"open_count": schema.Int64Attribute{Computed: true, Description: "`counts.open`, as a number to use in a precondition or an output."},
			"truncated":  schema.BoolAttribute{Computed: true, Description: "True when more proposals matched than `limit`. The list is the most serious first; raise `limit` or filter by agent to see the rest."},
			"stale": schema.BoolAttribute{
				Computed:    true,
				Description: "True when the server could not refresh the proposals from recent decisions just now and answered from what it stored. The answer is still true, only possibly a little behind.",
			},
			"advisory": schema.BoolAttribute{Computed: true, Description: "Always true: the answer is advice."},
			"note":     schema.StringAttribute{Computed: true, Description: "The server's note on what the proposals are."},
			"proposal_ids": schema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
				Description: "The ids of the listed proposals (`prop_` and 24 hex characters, made by the server), in the order of `items_json`. They are plain ids, safe to use as references; they are not a way to accept anything.",
			},
			"items_json": schema.StringAttribute{
				Computed: true,
				Description: "The listed proposals as a JSON array, most serious first: {id, level, agent_id, finding_id, action, state, queued, rank, severity, tool_name, name_unusual, server, recommendation, recommended_classes, mixed, can_accept, accept_note, loosens, evidence, reasons, would_not_catch, decision, superseded_by, notify_after, created_at, updated_at, link, advisory}. " +
					"`evidence` carries counts, closed signal names, the effect counted from stored decisions and up to three decision ids to read with `thoth_decisions` or `thothctl`; no argument value is ever present. " +
					"`decision` carries the action, when, the reason, the date a snooze ends and the classes accepted; who decided stays in the dashboard and the audit log, not in Terraform state. Tool names, servers, agent ids and reasons are untrusted data.",
			},
		},
	}
}

func (d *proposalsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	data := tfhelpers.RequireDataSourceClient(req, resp)
	if data == nil {
		return
	}
	d.client = data.Client
}

func (d *proposalsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var state proposalsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	query := client.ProposalsQuery{}
	if !state.AgentID.IsNull() && !state.AgentID.IsUnknown() {
		query.AgentID = strings.TrimSpace(state.AgentID.ValueString())
		if query.AgentID == "" {
			resp.Diagnostics.AddAttributeError(path.Root("agent_id"), "Empty agent_id", "agent_id must not be empty. Leave it out to read every agent's proposals.")
			return
		}
	}
	if !state.State.IsNull() && !state.State.IsUnknown() {
		query.State = state.State.ValueString()
	}
	if !state.IncludeQueued.IsNull() && !state.IncludeQueued.IsUnknown() {
		query.IncludeQueued = state.IncludeQueued.ValueBool()
	}
	if !state.Limit.IsNull() && !state.Limit.IsUnknown() {
		query.Limit = state.Limit.ValueInt64()
	}
	result, err := d.client.GetProposals(ctx, query)
	if err != nil {
		resp.Diagnostics.AddError(proposalsErrorSummary(err), proposalsErrorDetail(err))
		return
	}
	next, diags := proposalsState(state, result)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if next.Truncated.ValueBool() {
		resp.Diagnostics.AddAttributeWarning(path.Root("truncated"), "More proposals matched than are listed",
			"The server lists the most serious proposals first and stopped at `limit`. Raise `limit` (at most 100) or set `agent_id` to read the rest. "+
				"Do not treat the list as every proposal.")
	}
	if next.Stale.ValueBool() {
		resp.Diagnostics.AddAttributeWarning(path.Root("stale"), "The proposals may be a little behind",
			"The server could not refresh the proposals from recent decisions just now, so it answered from what it had stored. "+
				"The answer is true as of the last refresh. Read it again later if you need the latest.")
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// proposalsStatus is the HTTP status of an API error, or 0.
func proposalsStatus(err error) int {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode
	}
	return 0
}

func proposalsErrorSummary(err error) string {
	switch proposalsStatus(err) {
	case http.StatusBadRequest:
		return "The server did not accept the proposals query"
	case http.StatusUnauthorized, http.StatusForbidden:
		return "This credential cannot read the proposals"
	case http.StatusNotFound:
		return "This Thoth server has no proposals route"
	case http.StatusServiceUnavailable:
		return "The proposals could not be read right now"
	default:
		return "Error reading the proposals"
	}
}

func proposalsErrorDetail(err error) string {
	switch proposalsStatus(err) {
	case http.StatusBadRequest:
		return "Check `state` (proposed, accepted, declined, snoozed, expired, superseded or all), `limit` (1 to 100) and `agent_id`. (" + err.Error() + ")"
	case http.StatusUnauthorized, http.StatusForbidden:
		return "Reading proposals needs a credential that can read this workspace: an organization-scope API key with the `read` permission, or a signed-in session. " +
			"An agent-scoped, endpoint or fleet key cannot. This data source never accepts, declines or snoozes a proposal, so no other permission would help. (" + err.Error() + ")"
	case http.StatusNotFound:
		return "The server answered 404 for the proposals route. It is probably an older Thoth release that has recommendations but not remembered proposals: " +
			"upgrade the workspace, or read `thoth_tool_class_recommendations` instead. Check the tenant id and API host too. (" + err.Error() + ")"
	case http.StatusServiceUnavailable:
		return "The server could not read the stored proposals in time. It never returns a partial answer, so nothing was read. Retry later. (" + err.Error() + ")"
	default:
		return err.Error()
	}
}

// proposalItemFields are the fields of one proposal the route returns. Only these reach the state, so a field the
// server adds later (or that should never have been there) stays out until the provider names it.
var proposalItemFields = []string{
	"id", "level", "agent_id", "finding_id", "action", "state", "queued", "rank", "severity", "tool_name", "name_unusual",
	"server", "recommendation", "recommended_classes", "mixed", "can_accept", "accept_note", "loosens", "evidence",
	"reasons", "would_not_catch", "decision", "superseded_by", "notify_after", "created_at", "updated_at", "link", "advisory",
}

// proposalEvidenceFields are the fields of a proposal's `evidence`. No argument value is among them.
var proposalEvidenceFields = []string{
	"calls", "sessions", "first_seen", "last_seen", "decision_ids", "observed_signals", "held", "basis", "compare",
	"declared_classes", "name_proposal", "effect",
}

// proposalDecisionFields are the fields of a proposal's `decision` that reach the state. `by`, the person who decided,
// does not: the state file is read by more people than the audit log is, and who decided is in the dashboard and the
// audit log.
var proposalDecisionFields = []string{"action", "at", "reason", "until", "classes", "preview_id", "calls_at_decision"}

// keepFields returns a map holding only the named fields of in.
func keepFields(in map[string]any, fields []string) map[string]any {
	kept := make(map[string]any, len(fields))
	for _, field := range fields {
		if value, present := in[field]; present {
			kept[field] = value
		}
	}
	return kept
}

// proposalItems keeps the known fields of each proposal, and of its evidence and decision, in the server's order,
// and the ids of the listed proposals. Tool names and reasons stay as the data they are: nothing here builds a
// sentence from them.
func proposalItems(raw any) ([]any, []string) {
	list, _ := raw.([]any)
	out := make([]any, 0, len(list))
	ids := make([]string, 0, len(list))
	for _, entry := range list {
		item, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		kept := keepFields(item, proposalItemFields)
		if evidence, ok := item["evidence"].(map[string]any); ok {
			kept["evidence"] = keepFields(evidence, proposalEvidenceFields)
		}
		if decision, ok := item["decision"].(map[string]any); ok {
			kept["decision"] = keepFields(decision, proposalDecisionFields)
		}
		out = append(out, kept)
		if id := strings.TrimSpace(tfhelpers.GetString(item, "id")); id != "" {
			ids = append(ids, id)
		}
	}
	return out, ids
}

func proposalsState(state proposalsModel, result map[string]any) (proposalsModel, diag.Diagnostics) {
	counts := tfhelpers.GetMap(result, "counts")
	open := tfhelpers.GetInt64(counts, "open")
	object, diags := types.ObjectValue(proposalCountsAttrTypes, map[string]attr.Value{
		"open":     types.Int64Value(open),
		"queued":   types.Int64Value(tfhelpers.GetInt64(counts, "queued")),
		"accepted": types.Int64Value(tfhelpers.GetInt64(counts, "accepted")),
		"declined": types.Int64Value(tfhelpers.GetInt64(counts, "declined")),
		"snoozed":  types.Int64Value(tfhelpers.GetInt64(counts, "snoozed")),
	})
	state.Counts = object
	state.OpenCount = types.Int64Value(open)
	state.Truncated = types.BoolValue(tfhelpers.GetBool(result, "truncated"))
	state.Stale = types.BoolValue(tfhelpers.GetBool(result, "stale"))
	// A server that omits the flag is still giving advice: the answer is never anything else.
	state.Advisory = types.BoolValue(true)
	state.Note = nullableString(result, "note")
	items, ids := proposalItems(result["items"])
	state.ProposalIDs = tfhelpers.StringSliceValue(ids)
	state.ItemsJSON = types.StringValue(tfhelpers.ToJSONArrayString(items))
	return state, diags
}
