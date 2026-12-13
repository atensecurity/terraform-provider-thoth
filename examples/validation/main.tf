provider "thoth" {
  tenant_id    = var.tenant_id
  apex_domain  = var.apex_domain
  api_base_url = trimspace(var.api_base_url) != "" ? var.api_base_url : null
}

locals {
  policy_dir = "${path.module}/policies"

  pack_catalog_rows = try(jsondecode(data.thoth_governance_packs.catalog.packs_json), [])

  soc2_hipaa_pack_ids = distinct(compact([
    for row in local.pack_catalog_rows : trimspace(try(tostring(try(row.pack_id, row.id, row.slug, row.name)), ""))
    if contains(
      ["soc2", "hipaa"],
      lower(trimspace(try(tostring(try(row.regulation, row.regulatory_regime, row.regime)), "")))
    )
  ]))

  supported_catalog_pack_ids = [
    for pack_id in local.soc2_hipaa_pack_ids : pack_id
    if contains(var.fallback_regulatory_pack_ids, pack_id)
  ]

  regulatory_pack_ids = length(local.supported_catalog_pack_ids) > 0 ? local.supported_catalog_pack_ids : var.fallback_regulatory_pack_ids
  primary_pack_id     = local.regulatory_pack_ids[0]

  # Keep runtime policy bundles scoped to explicit agent identities only.
  # Applying to "all" can unintentionally govern unrelated MCP tooling
  # (for example local filesystem-safe sessions) and cause broad denies.
  bundle_assignments = [
    "agent:${var.coding_agent_id}",
    "agent:${var.security_analyst_agent_id}",
  ]

  pending_approvals = try(jsondecode(data.thoth_approvals.pending.data_json), [])
  auto_approval_decision_id = trimspace(try(tostring(try(
    local.pending_approvals[0].approval_id,
    local.pending_approvals[0].id,
  )), ""))
  approval_decision_id = trimspace(var.approval_decision_id) != "" ? trimspace(var.approval_decision_id) : local.auto_approval_decision_id

  registered_primary_agent_id = trimspace(try(var.registered_endpoint_agent_ids[0], ""))
  effective_scoped_key_agent_id = trimspace(var.scoped_key_agent_id) != "" ? trimspace(var.scoped_key_agent_id) : (
    var.register_endpoint_for_scoped_key_tests ? local.registered_primary_agent_id : ""
  )
  effective_scoped_key_endpoint_id = trimspace(var.scoped_key_endpoint_id) != "" ? trimspace(var.scoped_key_endpoint_id) : (
    var.register_endpoint_for_scoped_key_tests ? trimspace(try(thoth_endpoint.scoped_key_target[0].endpoint_id, "")) : ""
  )
}

resource "thoth_billing_overage_cap" "example" {
  overage_cap_usd = var.billing_overage_cap_usd
}

resource "thoth_governance_settings" "example" {
  compliance_profile = var.compliance_profile
  regulatory_regimes = var.regulatory_regimes

  shadow_low      = "allow"
  shadow_medium   = "step_up"
  shadow_high     = "block"
  shadow_critical = "block"

  tool_risk_overrides = {
    "tool_call:git_push"      = "high"
    "tool_call:vault_access"  = "critical"
    "tool_call:query_datadog" = "medium"
  }

  model_router_enabled          = var.enable_model_router_settings ? true : null
  model_router_default_provider = var.enable_model_router_settings ? "openai" : null
  model_router_default_model    = var.enable_model_router_settings ? "gpt-4.1" : null
  # GovAPI currently normalizes these arrays lexicographically; keep plan order aligned.
  model_router_allowed_providers  = var.enable_model_router_settings ? ["anthropic", "openai"] : null
  model_router_allowed_models     = var.enable_model_router_settings ? ["claude-sonnet-4-20250514", "gpt-4.1"] : null
  model_router_failover_providers = var.enable_model_router_settings ? ["anthropic"] : null

  secret_broker_enabled                = true
  secret_broker_provider               = "aws_secrets_manager"
  secret_broker_strict_endpoint_mode   = true
  secret_broker_fail_on_missing_secret = true
  secret_broker_allowed_hosts = [
    "api.anthropic.com",
    "api.datadoghq.com",
    "api.openai.com",
  ]

  secret_broker_auth_bindings_json = jsonencode([
    {
      host_pattern = "api.openai.com"
      header       = "Authorization"
      secret_ref   = "aws-secrets://example/openai/api-key"
      prefix       = "Bearer"
    },
    {
      host_pattern = "api.anthropic.com"
      header       = "x-api-key"
      secret_ref   = "aws-secrets://example/anthropic/api-key"
      prefix       = ""
    }
  ])
}

resource "thoth_webhook_settings" "example" {
  webhook_enabled       = true
  webhook_url           = var.integration_webhook_url
  webhook_secret        = var.integration_webhook_secret
  test_webhook_on_apply = var.run_webhook_test
}

resource "thoth_webhook_test" "example" {
  count   = var.run_webhook_test ? 1 : 0
  trigger = var.run_id

  depends_on = [thoth_webhook_settings.example]
}

resource "thoth_siem_settings" "example" {
  siem_provider         = var.siem_provider
  siem_webhook_enabled  = true
  siem_webhook_provider = var.siem_provider
  siem_webhook_url      = var.integration_webhook_url
  siem_webhook_secret   = var.integration_webhook_secret
}

resource "thoth_pam_settings" "example" {
  count = var.enable_pam_settings ? 1 : 0

  pam_enabled                 = true
  pam_provider                = var.pam_provider
  pam_request_url             = var.pam_request_url
  pam_request_timeout_seconds = var.pam_request_timeout_seconds
  pam_callback_secret         = var.pam_callback_secret
  pam_request_secret          = var.pam_request_secret
  pam_request_auth_token      = var.pam_request_auth_token
}

resource "thoth_browser_provider" "chrome" {
  provider_name = "chrome"
  name          = "Example Chrome Enterprise"
  enabled       = true
  status        = "connected"

  config_json = jsonencode({
    org_unit = "example/engineering"
  })
}

resource "thoth_browser_policy" "chrome_guardrails" {
  provider_name    = thoth_browser_provider.chrome.provider_name
  policy_id        = "tenant-example-chrome-guardrails"
  name             = "Example Browser Guardrails"
  enforcement_mode = "enforce"
  active           = true

  metadata_json = jsonencode({
    owner      = "security@example.com"
    compliance = ["soc2", "hipaa"]
  })

  policy_json = jsonencode({
    block_extensions          = ["unsafe-extension-id"]
    block_file_upload_domains = ["dropbox.com", "drive.google.com"]
    allowlist_domains         = ["github.com", "atensecurity.com"]
    extension_settings = {
      "unsafe-extension-id" = {
        installation_mode = "blocked"
      }
    }
  })
}

resource "thoth_browser_enrollment" "coding_agent_device" {
  provider_name   = thoth_browser_provider.chrome.provider_name
  enrollment_id   = "tenant-example-coding-agent-enrollment"
  user_id         = var.coding_agent_id
  device_id       = var.endpoint_id
  browser_profile = "default"
  status          = "active"

  metadata_json = jsonencode({
    source = "terraform"
    team   = "platform-security"
  })
}

resource "thoth_mcp_vendor" "openai" {
  count = var.enable_mcp_vendor_registry_tests ? 1 : 0

  vendor_id     = "openai"
  display_name  = "OpenAI"
  approved      = true
  host_patterns = ["api.openai.com", "*.openai.com"]
  source        = "terraform"
  notes         = "provider coverage"
}

resource "thoth_mcp_vendor" "partner_api" {
  count = var.enable_mcp_vendor_registry_tests ? 1 : 0

  vendor_id     = "partner-api"
  display_name  = "Partner API"
  approved      = true
  host_patterns = ["api.partner.example", "*.partner.example"]
  source        = "terraform"
  notes         = "provider coverage"
}

resource "thoth_mcp_catalog_verify" "security_engineer" {
  count = var.enable_mcp_catalog_verify_test ? 1 : 0

  trigger         = var.run_id
  environment     = "dev"
  principal       = "role:security-engineer"
  human_role      = "security-engineer"
  human_principal = var.mcp_catalog_verify_human_principal
  human_groups    = var.mcp_catalog_verify_human_groups
  auth_context_json = jsonencode({
    principal       = "role:security-engineer"
    human_role      = "security-engineer"
    human_principal = var.mcp_catalog_verify_human_principal
  })
}

resource "thoth_mdm_provider" "primary" {
  count = var.enable_mdm_provider ? 1 : 0

  provider_name = var.mdm_provider_name
  name          = "Example Jamf"
  enabled       = true

  config_json = jsonencode({
    base_url      = var.mdm_base_url
    client_id     = var.mdm_client_id
    client_secret = var.mdm_client_secret
  })
}

resource "thoth_mdm_sync" "primary" {
  count = var.enable_mdm_provider && var.run_mdm_sync ? 1 : 0

  provider_name       = thoth_mdm_provider.primary[0].provider_name
  wait_for_completion = false
  timeout_seconds     = 180
}

resource "thoth_policy_bundle" "example_dlp" {
  name             = "example-global-dlp"
  description      = "Example DLP and confused-deputy baseline"
  framework        = "OPA"
  raw_policy       = trimspace(file("${local.policy_dir}/example-dlp-governance.rego"))
  assignments      = local.bundle_assignments
  enforcement_mode = "enforce"
  status           = "active"
}

resource "thoth_policy_bundle" "example_coding_integrity" {
  name             = "example-coding-integrity"
  description      = "Example coding integrity and secret access controls"
  framework        = "OPA"
  raw_policy       = trimspace(file("${local.policy_dir}/example-coding-integrity.rego"))
  assignments      = ["agent:${var.coding_agent_id}"]
  enforcement_mode = "enforce"
  status           = "active"
}

resource "thoth_policy_bundle" "example_security_analyst" {
  name             = "example-security-analyst"
  description      = "Example security analyst least-privilege policy"
  framework        = "CEDAR"
  raw_policy       = trimspace(file("${local.policy_dir}/example-security-analyst.cedar"))
  assignments      = ["agent:${var.security_analyst_agent_id}"]
  enforcement_mode = "enforce"
  status           = "active"
}

resource "thoth_pack_assignment_bulk" "soc2_hipaa" {
  pack_ids           = local.regulatory_pack_ids
  all_agents         = true
  approval_policy_id = "default"

  mismatch_boost     = 20
  delegation_boost   = 15
  trust_floor        = 0.15
  critical_threshold = 0.90

  trigger = var.run_id
}

resource "thoth_pack_assignment" "coding_primary" {
  agent_id = var.coding_agent_id
  pack_id  = local.primary_pack_id

  approval_policy_id = "default"
  mismatch_boost     = 20
  delegation_boost   = 15
  trust_floor        = 0.15
  critical_threshold = 0.90
}

resource "thoth_policy_sync" "apply" {
  count = var.enable_policy_sync ? 1 : 0

  trigger               = var.run_id
  wait_for_completion   = true
  poll_interval_seconds = var.policy_sync_poll_interval_seconds
  timeout_seconds       = var.policy_sync_timeout_seconds

  depends_on = [
    thoth_policy_bundle.example_dlp,
    thoth_policy_bundle.example_coding_integrity,
    thoth_policy_bundle.example_security_analyst,
    thoth_pack_assignment_bulk.soc2_hipaa,
    thoth_pack_assignment.coding_primary,
  ]
}

resource "thoth_evidence_backfill" "recent" {
  count = var.enable_evidence_backfill ? 1 : 0

  trigger                = var.run_id
  limit                  = var.evidence_backfill_limit
  include_blocked_events = var.evidence_backfill_include_blocked_events
  integration_id         = var.evidence_backfill_integration_id
  dry_run                = var.evidence_backfill_dry_run

  depends_on = [
    thoth_policy_bundle.example_dlp,
    thoth_policy_bundle.example_coding_integrity,
    thoth_policy_bundle.example_security_analyst,
    thoth_pack_assignment_bulk.soc2_hipaa,
    thoth_pack_assignment.coding_primary,
    thoth_policy_sync.apply,
  ]
}

resource "thoth_decision_field_backfill" "recent" {
  trigger                = var.run_id
  limit                  = var.decision_field_backfill_limit
  window_hours           = var.decision_field_backfill_window_hours
  include_blocked_events = var.decision_field_backfill_include_blocked_events
  dry_run                = var.decision_field_backfill_dry_run

  depends_on = [
    thoth_policy_bundle.example_dlp,
    thoth_policy_bundle.example_coding_integrity,
    thoth_policy_bundle.example_security_analyst,
    thoth_pack_assignment_bulk.soc2_hipaa,
    thoth_pack_assignment.coding_primary,
    thoth_policy_sync.apply,
  ]
}

resource "thoth_fleet" "example" {
  name             = var.fleet_name
  region           = "us-west-2"
  rollout_strategy = "staged"
  rollout_pct      = 100
  status           = "active"
}

resource "thoth_endpoint" "scoped_key_target" {
  count = var.register_endpoint_for_scoped_key_tests ? 1 : 0

  endpoint_id      = trimspace(var.registered_endpoint_id)
  hostname         = trimspace(var.registered_endpoint_hostname)
  environment      = trimspace(var.registered_endpoint_environment)
  status           = "online"
  enforcement_mode = trimspace(var.registered_endpoint_environment) == "dev" ? "shadow" : "enforce"
  fleet_id         = thoth_fleet.example.fleet_id
  provider_name    = "terraform"
  agent_ids        = var.registered_endpoint_agent_ids
}

resource "thoth_fleet_api_key" "fleet_read" {
  name            = "tenant-example-fleet-read"
  scope_target_id = thoth_fleet.example.fleet_id
  permissions     = ["read"]
  ttl_seconds     = 86400
  jit_reason      = "terraform-provider-coverage"
}

resource "thoth_agent_api_key" "coding_agent_read" {
  count = var.enable_agent_endpoint_key_tests && local.effective_scoped_key_agent_id != "" ? 1 : 0

  name            = "tenant-example-coding-agent-read"
  scope_target_id = local.effective_scoped_key_agent_id
  permissions     = ["read", "write", "execute"]
  ttl_seconds     = 86400
  jit_reason      = "terraform-provider-coverage"
}

resource "thoth_endpoint_api_key" "endpoint_read" {
  count = var.enable_agent_endpoint_key_tests && local.effective_scoped_key_endpoint_id != "" ? 1 : 0

  name            = "tenant-example-endpoint-read"
  scope_target_id = local.effective_scoped_key_endpoint_id
  permissions     = ["read", "execute"]
  ttl_seconds     = 86400
  jit_reason      = "terraform-provider-coverage"
}

resource "thoth_approval_decision" "manual_probe" {
  count = var.enable_approval_decision_test && local.approval_decision_id != "" ? 1 : 0

  approval_id = local.approval_decision_id
  decision    = var.approval_decision
}

data "thoth_approvals" "pending" {
  status   = "pending"
  page     = 1
  per_page = 1
}

data "thoth_governance_packs" "catalog" {}

data "thoth_mcp_vendors" "registry_all" {
  count = var.enable_mcp_registry_report_data_sources ? 1 : 0
}

data "thoth_mcp_vendors" "registry_approved" {
  count    = var.enable_mcp_registry_report_data_sources ? 1 : 0
  approved = true
}

data "thoth_mcp_inventory_report" "weekly" {
  count        = var.enable_mcp_registry_report_data_sources ? 1 : 0
  window_hours = var.mcp_inventory_report_window_hours
}

data "thoth_governance_pack_rules" "primary" {
  pack_id = local.primary_pack_id
}

data "thoth_governance_pack_rule_versions" "primary" {
  pack_id = local.primary_pack_id
}

data "thoth_effective_policy_bundles" "coding_agent" {
  agent_id = var.coding_agent_id
}

data "thoth_governance_runtime_status" "dev" {
  environment = "dev"
}

data "thoth_governance_tools" "summary" {
  window_hours = 24
  limit        = 50
}

data "thoth_governance_feed" "recent" {
  page     = 1
  per_page = 50
  sort_by  = "occurred_at"
  sort_dir = "desc"
}

data "thoth_governance_evidence_slos" "recent" {
  window_hours = var.report_days * 24
  scan_limit   = 20000
}

data "thoth_governance_reports_overview" "overview" {
  days = var.report_days
}

data "thoth_governance_day7_report" "day7" {
  days = var.report_days
}

data "thoth_governance_cost_report" "cost" {
  days = var.report_days
  rate = var.cost_rate_per_1k
}

data "thoth_report_data" "latest_governance" {
  count = var.enable_airs_snapshot_probe ? 1 : 0

  cadence     = "7d"
  status      = "COMPLETED"
  report_type = "governance"
}

data "thoth_report_data" "latest_post_approval_gap" {
  count = var.enable_airs_snapshot_probe ? 1 : 0

  cadence     = "7d"
  status      = "COMPLETED"
  report_type = "post_approval_gap"
}

data "thoth_api_key_metrics" "metrics" {}

data "thoth_api_keys" "fleet_scoped" {
  scope_level     = "fleet"
  scope_target_id = thoth_fleet.example.fleet_id
}
