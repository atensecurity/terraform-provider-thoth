# Limits for every agent in the workspace that enforces.
# An API key can add a limit or lower an amount. Removing or raising one needs a
# signed-in org admin with a recent second factor (use_thothctl_session = true).
resource "thoth_org_limits" "this" {
  blocked_tools   = ["drop_table"]
  blocked_classes = ["credential_access"]

  amount_limits = [
    { tool_name = "send_wire", argument = "payment.amount", max = 10000 },
  ]
}

# Which limits apply to one agent, its exceptions included.
data "thoth_effective_settings" "payments" {
  agent_id = "payments-agent"

  depends_on = [thoth_org_limits.this]
}

output "payments_agent_limits" {
  value = data.thoth_effective_settings.payments.org_limits.limits
}
