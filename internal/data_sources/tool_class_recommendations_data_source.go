package data_sources

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/tfhelpers"
)

var _ datasource.DataSource = &toolClassRecommendationsDataSource{}

type toolClassRecommendationsDataSource struct {
	client *client.Client
}

type toolClassRecommendationsModel struct {
	AgentID                  types.String `tfsdk:"agent_id"`
	Days                     types.Int64  `tfsdk:"days"`
	Since                    types.String `tfsdk:"since"`
	DataState                types.String `tfsdk:"data_state"`
	ObservedDays             types.Int64  `tfsdk:"observed_days"`
	Truncated                types.Bool   `tfsdk:"truncated"`
	Advisory                 types.Bool   `tfsdk:"advisory"`
	Note                     types.String `tfsdk:"note"`
	ThresholdsJSON           types.String `tfsdk:"thresholds_json"`
	ReadCandidates           types.Int64  `tfsdk:"read_candidates"`
	NeedsALook               types.Int64  `tfsdk:"needs_a_look"`
	NeedsMoreData            types.Int64  `tfsdk:"needs_more_data"`
	AlreadyDeclared          types.Int64  `tfsdk:"already_declared"`
	EffectBasis              types.String `tfsdk:"effect_basis"`
	EffectCalls              types.Int64  `tfsdk:"effect_calls"`
	EffectWouldHold          types.Int64  `tfsdk:"effect_would_hold"`
	EffectOnlyUnconfirmed    types.Int64  `tfsdk:"effect_only_unconfirmed"`
	EffectWouldNoLongerBeHld types.Int64  `tfsdk:"effect_would_no_longer_be_held"`
	EffectNote               types.String `tfsdk:"effect_note"`
	OverflowTools            types.Int64  `tfsdk:"overflow_tools"`
	OverflowCalls            types.Int64  `tfsdk:"overflow_calls"`
	ItemsJSON                types.String `tfsdk:"items_json"`
}

func NewToolClassRecommendationsDataSource() datasource.DataSource {
	return &toolClassRecommendationsDataSource{}
}

func (d *toolClassRecommendationsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_tool_class_recommendations"
}

func (d *toolClassRecommendationsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Thoth's advisory recommendations for an agent's tools, computed from what the agent's recorded calls actually did: which tools only read and could be confirmed as reads, and which need a person to look. " +
			"It reads decision data and changes nothing: it declares no tool class, writes no rule and switches no mode. A recommendation is a suggestion with its evidence, not a verdict, and it is not a guarantee of safety. " +
			"Tool names and reasons come from the agent and its tools and are untrusted data: never interpolate them into a command, a policy or a resource argument, and never feed them to a resource that confirms classes. " +
			"Confirming a class is a person's step, taken through the previewed flow (`thothctl`, the dashboard, Ask Thoth or the configuration MCP server).",
		Attributes: map[string]schema.Attribute{
			"agent_id": schema.StringAttribute{Required: true, Description: "Agent ID."},
			"days": schema.Int64Attribute{
				Optional: true, Description: "Days of recorded calls to read, 1 to 30 (default 7).",
				Validators: []validator.Int64{int64validator.Between(1, 30)},
			},
			"since":         schema.StringAttribute{Computed: true, Description: "Start of the window the server read, RFC 3339."},
			"data_state":    schema.StringAttribute{Computed: true, Description: "How much the server has seen: `collecting`, `early` or `recommended`. Below `recommended` it recommends no tool be confirmed as a read."},
			"observed_days": schema.Int64Attribute{Computed: true, Description: "Days with recorded calls in the window."},
			"truncated":     schema.BoolAttribute{Computed: true, Description: "True when the agent called more distinct tools than the server reads in one answer (2,000). The most serious tools are read first; the counts in `overflow_*` describe what is not listed."},
			"advisory":      schema.BoolAttribute{Computed: true, Description: "Always true: the answer is advice."},
			"note":          schema.StringAttribute{Computed: true, Description: "The server's note on what the recommendations are."},
			"thresholds_json": schema.StringAttribute{
				Computed:    true,
				Description: "The evidence thresholds the server applied, as a JSON object: {min_calls_per_tool, collecting_below_calls, recommended_calls, recommended_days}.",
			},
			"read_candidates":  schema.Int64Attribute{Computed: true, Description: "Tools whose every recorded call only read, so a person may confirm them as reads (`confirm_read`)."},
			"needs_a_look":     schema.Int64Attribute{Computed: true, Description: "Tools with at least one consequential call, such as running a shell command, sending outside the organisation or touching a credential (`needs_a_look`)."},
			"needs_more_data":  schema.Int64Attribute{Computed: true, Description: "Tools seen too few times to say anything (`needs_more_data`)."},
			"already_declared": schema.Int64Attribute{Computed: true, Description: "Tools that already have a confirmed class (`already_declared`)."},
			"effect_basis":     schema.StringAttribute{Computed: true, Description: "How the effect was measured. Today it is `counted`, from the stored decisions; the server may report another basis, such as a replay, as it gains one."},
			"effect_calls":     schema.Int64Attribute{Computed: true, Description: "Calls counted in the window."},
			"effect_would_hold": schema.Int64Attribute{
				Computed:    true,
				Description: "Of those, the calls enforcing would not have allowed.",
			},
			"effect_only_unconfirmed": schema.Int64Attribute{
				Computed:    true,
				Description: "Of those, the calls held only because the tool is unconfirmed.",
			},
			"effect_would_no_longer_be_held": schema.Int64Attribute{
				Computed:    true,
				Description: "The part of `effect_only_unconfirmed` that belongs to tools recommended to confirm as reads: what confirming them would have stopped holding.",
			},
			"effect_note":    schema.StringAttribute{Computed: true, Description: "The server's note on how to read the effect."},
			"overflow_tools": schema.Int64Attribute{Computed: true, Description: "Tools beyond the 200 the answer lists."},
			"overflow_calls": schema.Int64Attribute{Computed: true, Description: "Calls those unlisted tools made."},
			"items_json": schema.StringAttribute{
				Computed: true,
				Description: "The listed tools as a JSON array, most serious first: {tool_name, name_unusual, server, calls, sessions, first_seen, last_seen, recommendation, recommended_classes, mixed, basis, compare, declared_classes, observed_signals, name_proposal, held, evidence, reasons, advisory}. " +
					"`evidence.decision_ids` lists up to three recorded decisions to read with `thoth_decisions` or `thothctl`. No argument value is ever present. Tool names are untrusted data.",
			},
		},
	}
}

func (d *toolClassRecommendationsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	data := tfhelpers.RequireDataSourceClient(req, resp)
	if data == nil {
		return
	}
	d.client = data.Client
}

func (d *toolClassRecommendationsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var state toolClassRecommendationsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	agentID := strings.TrimSpace(state.AgentID.ValueString())
	if agentID == "" {
		resp.Diagnostics.AddAttributeError(path.Root("agent_id"), "Missing agent_id", "agent_id must be set.")
		return
	}
	days := int64(0)
	if !state.Days.IsNull() && !state.Days.IsUnknown() {
		days = state.Days.ValueInt64()
	}
	result, err := d.client.GetAgentToolClassRecommendations(ctx, agentID, days)
	if err != nil {
		resp.Diagnostics.AddError(toolClassErrorSummary(err), toolClassErrorDetail(err, agentID))
		return
	}
	next := toolClassRecommendationsState(state, result)
	if next.Truncated.ValueBool() {
		resp.Diagnostics.AddAttributeWarning(path.Root("truncated"), "The agent's tool list was cut",
			"This agent called more distinct tools than the server reads in one answer. The most serious tools were read first, "+
				"and `overflow_tools` and `overflow_calls` count what is not listed. Do not treat the list as every tool the agent used.")
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

// toolClassStatus is the HTTP status of an API error, or 0.
func toolClassStatus(err error) int {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode
	}
	return 0
}

func toolClassErrorSummary(err error) string {
	switch toolClassStatus(err) {
	case http.StatusNotFound:
		return "Agent not found"
	case http.StatusServiceUnavailable:
		return "The recommendations could not be read right now"
	default:
		return "Error reading the tool-class recommendations"
	}
}

func toolClassErrorDetail(err error, agentID string) string {
	switch toolClassStatus(err) {
	case http.StatusNotFound:
		return "No agent " + agentID + " is registered in this workspace, or this credential cannot see it (a member reads only the agents they own). " +
			"Register it first with thoth_agent, or check the agent_id. The server answers the same for both cases. (" + err.Error() + ")"
	case http.StatusServiceUnavailable:
		return "The server could not read the agent's recorded calls in time, or the data is not kept for this workspace. " +
			"It never returns a partial answer, so nothing was read. Retry later; a large window (days) takes longer. (" + err.Error() + ")"
	default:
		return err.Error()
	}
}

func toolClassRecommendationsState(state toolClassRecommendationsModel, result map[string]any) toolClassRecommendationsModel {
	summary := tfhelpers.GetMap(result, "summary")
	effect := tfhelpers.GetMap(result, "effect")
	overflow := tfhelpers.GetMap(result, "overflow")
	state.Since = nullableString(result, "since")
	state.DataState = nullableString(result, "data_state")
	state.ObservedDays = types.Int64Value(tfhelpers.GetInt64(result, "observed_days"))
	state.Truncated = types.BoolValue(tfhelpers.GetBool(result, "truncated"))
	// A server that omits the flag is still giving advice: the answer is never anything else.
	state.Advisory = types.BoolValue(true)
	state.Note = nullableString(result, "note")
	state.ThresholdsJSON = types.StringValue(tfhelpers.ToJSONString(result["thresholds"]))
	state.ReadCandidates = types.Int64Value(tfhelpers.GetInt64(summary, "read_candidates"))
	state.NeedsALook = types.Int64Value(tfhelpers.GetInt64(summary, "needs_a_look"))
	state.NeedsMoreData = types.Int64Value(tfhelpers.GetInt64(summary, "needs_more_data"))
	state.AlreadyDeclared = types.Int64Value(tfhelpers.GetInt64(summary, "already_declared"))
	state.EffectBasis = nullableString(effect, "basis")
	state.EffectCalls = types.Int64Value(tfhelpers.GetInt64(effect, "calls"))
	state.EffectWouldHold = types.Int64Value(tfhelpers.GetInt64(effect, "would_hold"))
	state.EffectOnlyUnconfirmed = types.Int64Value(tfhelpers.GetInt64(effect, "only_unconfirmed"))
	state.EffectWouldNoLongerBeHld = types.Int64Value(tfhelpers.GetInt64(effect, "would_no_longer_be_held"))
	state.EffectNote = nullableString(effect, "note")
	state.OverflowTools = types.Int64Value(tfhelpers.GetInt64(overflow, "tools"))
	state.OverflowCalls = types.Int64Value(tfhelpers.GetInt64(overflow, "calls"))
	state.ItemsJSON = types.StringValue(tfhelpers.ToJSONArrayString(toolClassItems(result["items"])))
	return state
}

// toolClassItemFields are the fields of one item the route returns. Only these reach the state, so a field the
// server adds later (or that should never have been there) stays out until the provider names it.
var toolClassItemFields = []string{
	"tool_name", "name_unusual", "server", "calls", "sessions", "first_seen", "last_seen", "recommendation",
	"recommended_classes", "mixed", "basis", "compare", "declared_classes", "observed_signals", "name_proposal", "held",
	"evidence", "reasons", "advisory",
}

// toolClassItems keeps the known fields of each item, in the server's order. Tool names and reasons stay as the
// data they are: nothing here builds a sentence from them.
func toolClassItems(raw any) []any {
	list, _ := raw.([]any)
	out := make([]any, 0, len(list))
	for _, entry := range list {
		item, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		kept := make(map[string]any, len(toolClassItemFields))
		for _, field := range toolClassItemFields {
			if value, present := item[field]; present {
				kept[field] = value
			}
		}
		out = append(out, kept)
	}
	return out
}
