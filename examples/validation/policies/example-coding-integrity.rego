package thoth.policies.coding_integrity

import future.keywords.if

# thoth_rule effect=BLOCK action_prefix=tool_call:git_push purpose=internal min_sensitivity=internal reason=Source_Code_Exfiltration_Risk
# thoth_rule effect=STEP_UP action_prefix=tool_call:vault_access reason=Privileged_Secret_Access_Requires_Human
# thoth_rule effect=BLOCK action_prefix=tool_call:git_ min_behavioral_score=0.90 reason=Moses_Anomalous_Code_Traversal

default_critical_threshold := 0.90

critical_threshold := value if {
  value := input.behavioral_controls.critical_threshold
  is_number(value)
}

critical_threshold := default_critical_threshold if {
  not is_number(input.behavioral_controls.critical_threshold)
}

allowed_actions := {
  "tool_call:git_read",
  "tool_call:git_commit",
  "tool_call:npm_install",
}

sensitivity_label_allowed if {
  input.context.sensitivity_label == "public"
}

sensitivity_label_allowed if {
  input.context.sensitivity_label == "internal"
}

# Flag when this request is within the coding-control surface.
is_coding_action if {
  startswith(input.action, "tool_call:git_")
}

is_coding_action if {
  input.action == "tool_call:npm_install"
}

is_coding_action if {
  input.action == "tool_call:vault_access"
}

# Provider validation requires explicit principal/action/context references.
principal_id := object.get(input.principal, "id", "")

# Coding actions must stay in internal purpose and approved sensitivity tiers.
deny if {
  is_coding_action
  input.context.purpose != "internal"
}

deny if {
  is_coding_action
  not sensitivity_label_allowed
}

# Keep explicit allow list for coding actions to preserve least-privilege shape.
deny if {
  is_coding_action
  input.action != "tool_call:vault_access"
  not allowed_actions[input.action]
}

# Block pushes to public destinations when the payload is not public.
deny if {
  input.action == "tool_call:git_push"
  input.context.destination == "public_github"
  input.context.sensitivity_label != "public"
}

# Require step-up path for privileged secret access calls.
deny if {
  input.action == "tool_call:vault_access"
  principal_id != ""
}

# Block anomalous exploratory behavior detected by MOSES.
deny if {
  is_coding_action
  input.moses_metrics.behavioral_score >= critical_threshold
}
