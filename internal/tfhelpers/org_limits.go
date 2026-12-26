package tfhelpers

import (
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// What the organisation's limits look like to Terraform. The resource and the data source share these so they read them
// the same way.

// OrgAmountLimit is the largest amount a call to a tool may carry before it is held.
type OrgAmountLimit struct {
	ToolName string  `tfsdk:"tool_name" json:"tool_name"`
	Argument string  `tfsdk:"argument" json:"argument"`
	Max      float64 `tfsdk:"max" json:"max"`
}

// OrgLimits is the limits without their exceptions.
type OrgLimits struct {
	BlockedTools   []string
	BlockedClasses []string
	AmountLimits   []OrgAmountLimit
}

// OrgAmountLimitAttrTypes is the object type of one amount limit in state.
func OrgAmountLimitAttrTypes() map[string]attr.Type {
	return map[string]attr.Type{"tool_name": types.StringType, "argument": types.StringType, "max": types.Float64Type}
}

// OrgLimitExceptionAttrTypes is the object type of one exception in state.
func OrgLimitExceptionAttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"exception_id": types.StringType,
		"agent_id":     types.StringType,
		"limit":        types.StringType,
		"max":          types.Float64Type,
		"reason":       types.StringType,
		"expires_at":   types.StringType,
		"status":       types.StringType,
		"approved_by":  types.StringType,
		"approved_at":  types.StringType,
	}
}

func objectsIn(out map[string]any, key string) []map[string]any {
	items := []map[string]any{}
	raw, _ := out[key].([]any)
	for _, entry := range raw {
		if m, ok := entry.(map[string]any); ok {
			items = append(items, m)
		}
	}
	return items
}

// ReadOrgLimits reads the limits out of a response.
func ReadOrgLimits(out map[string]any) OrgLimits {
	limits := OrgLimits{BlockedTools: GetStringSlice(out, "blocked_tools"), BlockedClasses: GetStringSlice(out, "blocked_classes"), AmountLimits: []OrgAmountLimit{}}
	for _, m := range objectsIn(out, "amount_limits") {
		limits.AmountLimits = append(limits.AmountLimits, OrgAmountLimit{ToolName: GetString(m, "tool_name"), Argument: GetString(m, "argument"), Max: GetFloat64(m, "max")})
	}
	return limits
}

func missingFrom(items, from []string) []string {
	have := map[string]bool{}
	for _, item := range from {
		have[item] = true
	}
	missing := []string{}
	for _, item := range items {
		if !have[item] {
			missing = append(missing, item)
		}
	}
	return missing
}

// LoosenedBy says which of these limits next takes away or raises, a phrase for each. Thoth decides on the server whether
// a change loosens; this only says it before anything is applied.
func (l OrgLimits) LoosenedBy(next OrgLimits) []string {
	loosened := []string{}
	for _, tool := range missingFrom(l.BlockedTools, next.BlockedTools) {
		loosened = append(loosened, "tool:"+tool+" is removed")
	}
	for _, class := range missingFrom(l.BlockedClasses, next.BlockedClasses) {
		loosened = append(loosened, "class:"+class+" is removed")
	}
	for _, was := range l.AmountLimits {
		key, change := "amount:"+was.ToolName+":"+was.Argument, " is removed"
		for _, is := range next.AmountLimits {
			if is.ToolName != was.ToolName || is.Argument != was.Argument {
				continue
			}
			change = ""
			if is.Max > was.Max {
				change = " goes from " + strconv.FormatFloat(was.Max, 'f', -1, 64) + " to " + strconv.FormatFloat(is.Max, 'f', -1, 64)
			}
			break
		}
		if change != "" {
			loosened = append(loosened, key+change)
		}
	}
	return loosened
}

// Same reports whether two sets of limits are equal, whatever order they are in.
func (l OrgLimits) Same(other OrgLimits) bool {
	return len(l.LoosenedBy(other)) == 0 && len(other.LoosenedBy(l)) == 0
}

// FlattenOrgLimits turns the limits into state sets.
func FlattenOrgLimits(limits OrgLimits) (tools, classes, amounts types.Set, diags diag.Diagnostics) {
	texts := func(items []string) types.Set {
		values := make([]attr.Value, 0, len(items))
		for _, item := range items {
			values = append(values, types.StringValue(item))
		}
		set, d := types.SetValue(types.StringType, values)
		diags.Append(d...)
		return set
	}
	tools, classes = texts(limits.BlockedTools), texts(limits.BlockedClasses)
	values := make([]attr.Value, 0, len(limits.AmountLimits))
	for _, a := range limits.AmountLimits {
		object, d := types.ObjectValue(OrgAmountLimitAttrTypes(), map[string]attr.Value{
			"tool_name": types.StringValue(a.ToolName), "argument": types.StringValue(a.Argument), "max": types.Float64Value(a.Max),
		})
		diags.Append(d...)
		values = append(values, object)
	}
	amounts, d := types.SetValue(types.ObjectType{AttrTypes: OrgAmountLimitAttrTypes()}, values)
	diags.Append(d...)
	return tools, classes, amounts, diags
}

// OptionalFloat is null when the key is missing, so that no maximum never reads as a maximum of 0.
func OptionalFloat(m map[string]any, key string) types.Float64 {
	if m[key] == nil {
		return types.Float64Null()
	}
	return types.Float64Value(GetFloat64(m, key))
}

// FlattenOrgLimitExceptions turns the exceptions into a state list, sorted by agent and limit so the order never drifts, and
// counts the ones that apply now. Agent IDs and reasons are data written by admins and shown as data.
func FlattenOrgLimitExceptions(out map[string]any) (types.List, int64, diag.Diagnostics) {
	var diags diag.Diagnostics
	items := objectsIn(out, "exceptions")
	sort.SliceStable(items, func(i, j int) bool {
		a, b := GetString(items[i], "agent_id"), GetString(items[j], "agent_id")
		return a < b || a == b && GetString(items[i], "limit") < GetString(items[j], "limit")
	})
	var live int64
	values := make([]attr.Value, 0, len(items))
	for _, m := range items {
		// Thoth answers `expired` for an approved exception whose time has passed.
		if GetString(m, "status") == "approved" {
			live++
		}
		object, d := types.ObjectValue(OrgLimitExceptionAttrTypes(), map[string]attr.Value{
			"exception_id": types.StringValue(GetString(m, "exception_id")),
			"agent_id":     types.StringValue(GetString(m, "agent_id")),
			"limit":        types.StringValue(GetString(m, "limit")),
			"max":          OptionalFloat(m, "max"),
			"reason":       types.StringValue(GetString(m, "reason")),
			"expires_at":   types.StringValue(GetString(m, "expires_at")),
			"status":       types.StringValue(GetString(m, "status")),
			"approved_by":  types.StringValue(GetString(m, "approved_by")),
			"approved_at":  types.StringValue(GetString(m, "approved_at")),
		})
		diags.Append(d...)
		values = append(values, object)
	}
	list, d := types.ListValue(types.ObjectType{AttrTypes: OrgLimitExceptionAttrTypes()}, values)
	diags.Append(d...)
	return list, live, diags
}

// ChangedAt is when an organisation setting last changed, and empty when it was never set.
func ChangedAt(out map[string]any) string {
	at := GetString(out, "updated_at")
	if strings.HasPrefix(at, "0001-01-01") {
		return ""
	}
	return at
}
