package thoth.policies.global_dlp

import future.keywords.if

# thoth_rule effect=BLOCK action_prefix=tool_call: purpose=customer-facing min_sensitivity=internal reason=DLP_Violation_Purpose_Mismatch
# thoth_rule effect=BLOCK action_prefix=tool_call: drift=true min_behavioral_score=0.85 reason=Delegation_Privilege_Intersection_Violation

# Purpose-context guardrail: customer-facing requests must only use public data.
deny if {
  startswith(input.action, "tool_call:")
  input.context.purpose == "customer-facing"
  input.context.sensitivity_label != "public"
}

# Confused deputy guardrail: delegated agent cannot exceed initiating principal scope.
# input.initiated_by is empty until a stored delegation record exists, so this
# compares against claimed_initiated_by_permissions. That list is caller-asserted:
# it can make this rule stricter (a caller who declares a narrower envelope is
# held to it) but is never proof of authority.
deny if {
  principal_perms := object.get(input.principal, "permissions", [])
  initiated_perms := object.get(input, "claimed_initiated_by_permissions", [])
  count(principal_perms) > count(initiated_perms)
}

allow if {
  not deny
}
