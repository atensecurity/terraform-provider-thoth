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
