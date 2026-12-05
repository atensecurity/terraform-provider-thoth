package data_sources

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/tfhelpers"
)

var _ datasource.DataSource = &agentBaselineDataSource{}

type agentBaselineDataSource struct {
	client *client.Client
}

type agentBaselineModel struct {
	AgentID          types.String `tfsdk:"agent_id"`
	IncludeReport    types.Bool   `tfsdk:"include_report"`
	Enabled          types.Bool   `tfsdk:"enabled"`
	State            types.String `tfsdk:"state"`
	WindowID         types.String `tfsdk:"window_id"`
	StartedAt        types.String `tfsdk:"started_at"`
	FrozenAt         types.String `tfsdk:"frozen_at"`
	ProposedRevision types.Int64  `tfsdk:"proposed_revision"`
	AcceptedRevision types.Int64  `tfsdk:"accepted_revision"`
	AcceptedAt       types.String `tfsdk:"accepted_at"`
	DeviationMode    types.String `tfsdk:"deviation_mode"`
	DeviationAction  types.String `tfsdk:"deviation_action"`
	Incomplete       types.Bool   `tfsdk:"baseline_incomplete"`
	WindowDays       types.Int64  `tfsdk:"window_days"`
	WindowActions    types.Int64  `tfsdk:"window_actions"`
	WindowSessions   types.Int64  `tfsdk:"window_sessions"`
	MinimumsNotMet   types.List   `tfsdk:"minimums_not_met"`
	ReportRevision   types.Int64  `tfsdk:"report_revision"`
	ReportHash       types.String `tfsdk:"report_hash"`
	ReportJSON       types.String `tfsdk:"report_json"`
}

func NewAgentBaselineDataSource() datasource.DataSource {
	return &agentBaselineDataSource{}
}

func (d *agentBaselineDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_baseline"
}

func (d *agentBaselineDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "An agent's behavioural baseline, read-only: its state, the revisions, the deviation settings, the " +
			"open window's counts and, on request, the report. Thoth proposes a baseline and a person accepts or " +
			"declines it; this data source never changes anything. Use it to wait for an accepted baseline before " +
			"applying `thoth_agent_baseline_settings`. Reads carry counts, tool names and action classes, never an " +
			"argument value.",
		Attributes: map[string]schema.Attribute{
			"agent_id": schema.StringAttribute{Required: true, Description: "Agent ID."},
			"include_report": schema.BoolAttribute{
				Optional:    true,
				Description: "Also read the report: the open window's, or the proposed or accepted revision's (default false).",
			},
			"enabled": schema.BoolAttribute{Computed: true, Description: "False on a deployment without the behavioural baseline; the other attributes are then empty."},
			"state": schema.StringAttribute{
				Computed:    true,
				Description: "`off`, `learning`, `ready_to_review`, `proposed`, `accepted`, `declined` or `drift_review`.",
			},
			"window_id":           schema.StringAttribute{Computed: true, Description: "The learning window's identifier."},
			"started_at":          schema.StringAttribute{Computed: true, Description: "When the window started (RFC 3339)."},
			"frozen_at":           schema.StringAttribute{Computed: true, Description: "When the window was frozen for review (RFC 3339)."},
			"proposed_revision":   schema.Int64Attribute{Computed: true, Description: "The revision waiting for a person's decision (0 when none)."},
			"accepted_revision":   schema.Int64Attribute{Computed: true, Description: "The revision a person accepted (0 when none)."},
			"accepted_at":         schema.StringAttribute{Computed: true, Description: "When it was accepted (RFC 3339)."},
			"deviation_mode":      schema.StringAttribute{Computed: true, Description: "`off`, `observe` or `enforce`."},
			"deviation_action":    schema.StringAttribute{Computed: true, Description: "`hold` or `deny`; applies with `deviation_mode = \"enforce\"`."},
			"baseline_incomplete": schema.BoolAttribute{Computed: true, Description: "True when part of the window was not recorded, so the baseline may miss behaviour."},
			"window_days":         schema.Int64Attribute{Computed: true, Description: "Days the open window has covered."},
			"window_actions":      schema.Int64Attribute{Computed: true, Description: "Actions the open window has recorded."},
			"window_sessions":     schema.Int64Attribute{Computed: true, Description: "Sessions the open window has recorded."},
			"minimums_not_met": schema.ListAttribute{
				Computed: true, ElementType: types.StringType,
				Description: "The minimums (days, actions, sessions) the open window has not reached yet.",
			},
			"report_revision": schema.Int64Attribute{Computed: true, Description: "With `include_report`: the report's revision (0 for the open window)."},
			"report_hash":     schema.StringAttribute{Computed: true, Description: "With `include_report`: the report's hash, the value a person's accept or decline is bound to."},
			"report_json":     schema.StringAttribute{Computed: true, Description: "With `include_report`: the report as JSON (tool names, action classes and counts)."},
		},
	}
}

func (d *agentBaselineDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	data := tfhelpers.RequireDataSourceClient(req, resp)
	if data == nil {
		return
	}
	d.client = data.Client
}

func (d *agentBaselineDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var state agentBaselineModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	agentID := strings.TrimSpace(state.AgentID.ValueString())
	if agentID == "" {
		resp.Diagnostics.AddAttributeError(path.Root("agent_id"), "Missing agent_id", "agent_id must be set.")
		return
	}
	status, err := d.client.GetAgentBaseline(ctx, agentID)
	if err != nil {
		resp.Diagnostics.AddError("Error reading the baseline", err.Error())
		return
	}
	var report map[string]any
	if state.IncludeReport.ValueBool() && tfhelpers.BaselineEnabled(status) {
		report, err = d.client.GetAgentBaselineReport(ctx, agentID, 0)
		// No report in the current state is an answer, not a failure.
		if err != nil && !client.IsNotFound(err) {
			resp.Diagnostics.AddError("Error reading the baseline report", err.Error())
			return
		}
	}
	next := agentBaselineState(state, status, report)
	resp.Diagnostics.Append(resp.State.Set(ctx, &next)...)
}

func agentBaselineState(state agentBaselineModel, status, report map[string]any) agentBaselineModel {
	enabled := tfhelpers.BaselineEnabled(status)
	view := tfhelpers.BaselineStateView(status)
	stats := tfhelpers.GetMap(status, "window_stats")
	state.Enabled = types.BoolValue(enabled)
	state.State = types.StringValue(tfhelpers.BaselineStateName(status))
	state.WindowID = nullableString(view, "window_id")
	state.StartedAt = nullableString(view, "started_at")
	state.FrozenAt = nullableString(view, "frozen_at")
	state.ProposedRevision = types.Int64Value(tfhelpers.GetInt64(view, "proposed_revision"))
	state.AcceptedRevision = types.Int64Value(tfhelpers.GetInt64(view, "accepted_revision"))
	state.AcceptedAt = nullableString(view, "accepted_at")
	state.DeviationMode = nullableString(view, "deviation_mode")
	state.DeviationAction = nullableString(view, "deviation_action")
	state.Incomplete = types.BoolValue(tfhelpers.GetBool(view, "baseline_incomplete"))
	state.WindowDays = types.Int64Value(tfhelpers.GetInt64(stats, "days"))
	state.WindowActions = types.Int64Value(tfhelpers.GetInt64(stats, "actions"))
	state.WindowSessions = types.Int64Value(tfhelpers.GetInt64(stats, "sessions"))
	state.MinimumsNotMet = tfhelpers.StringSliceValue(tfhelpers.GetStringSlice(status, "minimums_not_met_now"))
	state.ReportRevision = types.Int64Null()
	state.ReportHash = types.StringNull()
	state.ReportJSON = types.StringNull()
	if len(report) > 0 {
		body := report
		if nested := tfhelpers.GetMap(report, "report"); len(nested) > 0 {
			body = nested
		}
		revision := tfhelpers.GetInt64(report, "revision")
		if revision == 0 {
			revision = tfhelpers.GetInt64(body, "revision")
		}
		state.ReportRevision = types.Int64Value(revision)
		state.ReportHash = nullableString(report, "report_hash")
		state.ReportJSON = types.StringValue(tfhelpers.ToJSONString(body))
	}
	return state
}
