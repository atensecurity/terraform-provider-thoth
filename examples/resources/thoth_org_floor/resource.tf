# Every agent in the workspace enforces, unless a live exception names it.
# An API key can turn the floor on or keep it. Lowering or removing it needs a
# signed-in org admin with a recent second factor (use_thothctl_session = true).
resource "thoth_org_floor" "this" {
  floor_mode = "enforce" # enforce | observe (observe means no floor)
}

# The mode one agent actually runs in, and which layer decided it.
data "thoth_effective_settings" "billing" {
  agent_id = "billing-agent"

  depends_on = [thoth_org_floor.this]
}

output "billing_agent_mode" {
  value = data.thoth_effective_settings.billing.settings["enforcement_mode"].value
}

output "live_floor_exceptions" {
  value = thoth_org_floor.this.live_exception_count
}
