package tfhelpers

// The behavioural baseline's states, as the enforcer names them.
const (
	BaselineStateAccepted    = "accepted"
	BaselineStateDriftReview = "drift_review"
)

// BaselineStateView returns the object that holds a baseline's state fields. govapi answers
// {"enabled": true, "state": {...}, "window_stats": {...}}: the fields sit under "state". An older or simplified
// answer carries them at the top level, and a string "state" there is the state's name, so fall back to the
// answer itself and keep the name.
func BaselineStateView(out map[string]any) map[string]any {
	if nested, ok := out["state"].(map[string]any); ok {
		return nested
	}
	return out
}

// BaselineEnabled reports whether the deployment has the baseline feature. An answer that does not say is
// treated as enabled, so only an explicit {"enabled": false} reads as off.
func BaselineEnabled(out map[string]any) bool {
	if enabled, ok := out["enabled"].(bool); ok {
		return enabled
	}
	return true
}

// BaselineStateName is the baseline's state name ("off", "learning", "ready_to_review", "proposed", "accepted",
// "declined", "drift_review"), from either answer shape.
func BaselineStateName(out map[string]any) string {
	if name, ok := out["state"].(string); ok {
		return name
	}
	return GetString(BaselineStateView(out), "state")
}

// BaselineAcceptsDeviationSettings reports whether the server will take a change of deviation settings: only
// once a revision is accepted, or in a drift review.
func BaselineAcceptsDeviationSettings(out map[string]any) bool {
	switch BaselineStateName(out) {
	case BaselineStateAccepted, BaselineStateDriftReview:
		return true
	}
	return false
}
