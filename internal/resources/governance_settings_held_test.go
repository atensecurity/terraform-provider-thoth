package resources

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// A key's thoth_governance_settings apply that lowers a tool's risk tier or loosens MCP control (off, observe,
// pass-through, a wider approved host list) is held by Thoth: the apply fails naming the setting and the pending
// change, and no state is set, so the next plan still shows the change until an admin approves it.
func TestGovernanceSettingsApplyHeldForApprovalNamesTheSetting(t *testing.T) {
	for kind, label := range map[string]string{
		"tool_risk_overrides": "Tool risk overrides",
		"mcp_control":         "MCP control",
		"secret_broker":       "Secret broker",
		"model_router":        "Model router",
		"something_new":       "Settings",
	} {
		c, writes := heldSettingsServer(t, kind)
		r := &governanceSettingsResource{client: c, tenantID: "test"}
		overrides, _ := types.MapValueFrom(context.Background(), types.StringType, map[string]string{"read_file": "low"})
		plan := governanceSettingsModel{ToolRiskOverrides: overrides, DeclaredRegulatoryRegimes: types.SetNull(types.StringType)}
		var d diag.Diagnostics
		_, ok := r.apply(context.Background(), plan, plan, &d)
		if ok || !d.HasError() || *writes != 1 {
			t.Fatalf("%s: %d %v", kind, *writes, d)
		}
		if got := d.Errors()[0].Summary(); got != label+" change awaits an admin's approval (0123456789abcdef01234567)" {
			t.Fatal(kind, got)
		}
		if !strings.Contains(d.Errors()[0].Detail(), "Nothing changed") {
			t.Fatal(d.Errors()[0].Detail())
		}
	}
}
