package resources

import (
	"errors"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// addHeldSettingsError reports a failed apply. A change Thoth held for an admin's approval (an API key's change that
// loosens a security setting) gets its own summary naming the setting and the pending change, so a CI log says plainly
// that nothing changed and which change waits. setting is what the summary calls it ("Recipient policy").
func addHeldSettingsError(diags *diag.Diagnostics, setting, summary string, err error) {
	var pending *client.SettingsChangePendingError
	if errors.As(err, &pending) {
		diags.AddError(setting+" change awaits an admin's approval ("+pending.ChangeID+")", pending.Error())
		return
	}
	diags.AddError(summary, err.Error())
}

// heldSettingsKindLabels names, for a held change of PUT /thoth/settings, the setting that waits, so a resource that
// writes several settings in one request (thoth_governance_settings) names the one Thoth held.
var heldSettingsKindLabels = map[string]string{
	"compliance_declaration": "Compliance declaration",
	"siem_destination":       "SIEM destination",
	"webhook_destination":    "Alert webhook",
	"tool_risk_overrides":    "Tool risk overrides",
	"mcp_control":            "MCP control",
	"secret_broker":          "Secret broker",
	"model_router":           "Model router",
}

// addHeldSettingsChangeError is addHeldSettingsError naming the setting from the held change's kind, or fallback when
// the kind is not one this provider names.
func addHeldSettingsChangeError(diags *diag.Diagnostics, fallback, summary string, err error) {
	var pending *client.SettingsChangePendingError
	if errors.As(err, &pending) {
		if label, ok := heldSettingsKindLabels[pending.Kind]; ok {
			fallback = label
		}
	}
	addHeldSettingsError(diags, fallback, summary, err)
}

// warnHeldDeviceDisable reports a destroy whose turn-off of an MDM or browser provider or a browser policy Thoth held
// for an admin's approval: Terraform stops managing it, and it stays on until a person approves turning it off. It
// reports false when err is not a held change.
func warnHeldDeviceDisable(diags *diag.Diagnostics, setting string, err error) bool {
	var pending *client.SettingsChangePendingError
	if !errors.As(err, &pending) {
		return false
	}
	diags.AddWarning("Turning off the "+setting+" awaits an admin's approval ("+pending.ChangeID+")",
		"Terraform has stopped managing the "+setting+"; it stays on until an admin approves. "+pending.Error())
	return true
}

// warnHeldSettingsRestore reports a destroy whose restore Thoth held for an admin's approval: Terraform stops managing
// the setting and the stored value stays as it is until a person approves the restore. It reports false when err is
// not a held change.
func warnHeldSettingsRestore(diags *diag.Diagnostics, setting string, err error) bool {
	var pending *client.SettingsChangePendingError
	if !errors.As(err, &pending) {
		return false
	}
	diags.AddWarning("Restoring the default "+setting+" awaits an admin's approval ("+pending.ChangeID+")",
		"Terraform has stopped managing the "+setting+". "+pending.Error())
	return true
}
