package tfhelpers

import (
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// What the organisation enforcement floor looks like to Terraform. The resource and the data source share these so
// they read the layer the same way.

const (
	// OrgFloorEnforce is the only floor there is: every agent enforces.
	OrgFloorEnforce = "enforce"
	// OrgFloorOpen is how Terraform spells "no floor". GovAPI stores the empty string; an unset layer is open.
	OrgFloorOpen = "observe"
)

// OrgEnforcementFloor maps the floor GovAPI returns to enforce or observe. An empty floor is open; any other value
// is a floor, as GovAPI itself reads it, so a value this provider does not know never reads as loosened.
func OrgEnforcementFloor(out map[string]any) string {
	switch strings.ToLower(strings.TrimSpace(GetString(out, "floor_mode"))) {
	case "", "observe", "off", "none", "open":
		return OrgFloorOpen
	default:
		return OrgFloorEnforce
	}
}

// OrgEnforcementExceptionAttrTypes is the object type of one exception in state.
func OrgEnforcementExceptionAttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"exception_id": types.StringType,
		"agent_id":     types.StringType,
		"reason":       types.StringType,
		"expires_at":   types.StringType,
		"status":       types.StringType,
		"approved_by":  types.StringType,
		"approved_at":  types.StringType,
		"expired":      types.BoolType,
	}
}

// FlattenOrgEnforcementExceptions turns the layer's exceptions into a state list, sorted by agent so the order never
// drifts, and counts the ones that apply now: approved and not expired. Agent IDs and reasons are data written by
// admins and shown as data; nothing here interprets them.
func FlattenOrgEnforcementExceptions(out map[string]any) (types.List, int64, diag.Diagnostics) {
	objectType := types.ObjectType{AttrTypes: OrgEnforcementExceptionAttrTypes()}
	items := []map[string]any{}
	if raw, ok := out["exceptions"].([]any); ok {
		for _, entry := range raw {
			if m, ok := entry.(map[string]any); ok {
				items = append(items, m)
			}
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return GetString(items[i], "agent_id") < GetString(items[j], "agent_id") })
	values := make([]attr.Value, 0, len(items))
	var live int64
	var diags diag.Diagnostics
	for _, m := range items {
		status := GetString(m, "status")
		expired := GetBool(m, "expired")
		if status == "approved" && !expired {
			live++
		}
		obj, d := types.ObjectValue(OrgEnforcementExceptionAttrTypes(), map[string]attr.Value{
			"exception_id": types.StringValue(GetString(m, "exception_id")),
			"agent_id":     types.StringValue(GetString(m, "agent_id")),
			"reason":       types.StringValue(GetString(m, "reason")),
			"expires_at":   types.StringValue(GetString(m, "expires_at")),
			"status":       types.StringValue(status),
			"approved_by":  types.StringValue(GetString(m, "approved_by")),
			"approved_at":  types.StringValue(GetString(m, "approved_at")),
			"expired":      types.BoolValue(expired),
		})
		diags.Append(d...)
		values = append(values, obj)
	}
	list, d := types.ListValue(objectType, values)
	diags.Append(d...)
	return list, live, diags
}

// OrgEnforcementExceptionsToResend returns the exceptions already saved, in the form a PUT takes them, so a write
// that only sets the floor keeps every one of them. GovAPI reads a PUT as the whole layer: an exception left out
// of it is removed, and an exception sent back with the same expiry is unchanged and so never a loosening, which
// is how an API key can keep the exceptions an admin made. The expiry string is passed back exactly as read.
func OrgEnforcementExceptionsToResend(out map[string]any) []map[string]any {
	resend := []map[string]any{}
	raw, ok := out["exceptions"].([]any)
	if !ok {
		return resend
	}
	for _, entry := range raw {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		resend = append(resend, map[string]any{
			"agent_id":   GetString(m, "agent_id"),
			"reason":     GetString(m, "reason"),
			"expires_at": GetString(m, "expires_at"),
		})
	}
	return resend
}
