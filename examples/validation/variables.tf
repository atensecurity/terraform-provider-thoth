variable "tenant_id" {
  description = "Tenant slug to configure."
  type        = string
  default     = "tenant-example"
}

variable "apex_domain" {
  description = "GovAPI apex domain for host derivation (expected: example.com)."
  type        = string
  default     = "example.com"
}

variable "api_base_url" {
  description = "Optional explicit GovAPI base URL override."
  type        = string
  default     = ""
}

variable "compliance_profile" {
  description = "Governance baseline profile for this tenant."
  type        = string
  default     = "healthcare"
}

variable "regulatory_regimes" {
  description = "Explicit regulatory obligations to load for baseline packs."
  type        = list(string)
  default     = ["soc2", "hipaa"]
}

variable "fallback_regulatory_pack_ids" {
  description = "Fallback regulatory pack IDs when catalog filtering is empty."
  type        = list(string)
  default     = ["soc2-type2", "hipaa-minimum-necessary"]
}

variable "billing_overage_cap_usd" {
  description = "Monthly variable spend cap in USD for billing control coverage."
  type        = number
  default     = 5000
}

variable "siem_provider" {
  description = "SIEM provider slug for integration settings."
  type        = string
  default     = "splunk"
}

variable "integration_webhook_url" {
  description = "Webhook target used for SIEM and governance outbound delivery."
  type        = string
  default     = "https://hooks.example.com/thoth/dev/events"
}

variable "integration_webhook_secret" {
  description = "Webhook signing secret used for outbound integration tests."
  type        = string
  sensitive   = true
  default     = "tenant-example-webhook-secret"
}

variable "run_webhook_test" {
  description = "Trigger live webhook test calls during apply."
  type        = bool
  default     = false
}

variable "pam_request_url" {
  description = "Outbound PAM step-up request endpoint."
  type        = string
  default     = "https://pam.example.com/v1/step-up"
}

variable "pam_provider" {
  description = "PAM provider slug."
  type        = string
  default     = "okta"
}

variable "enable_pam_settings" {
  description = "Enable PAM settings resource management."
  type        = bool
  default     = true
}

variable "pam_request_timeout_seconds" {
  description = "PAM request timeout in seconds."
  type        = number
  default     = 15
}

variable "pam_callback_secret" {
  description = "Shared secret for PAM callback validation."
  type        = string
  sensitive   = true
  default     = "tenant-example-pam-callback-secret"
}

variable "pam_request_secret" {
  description = "Shared secret sent to PAM for request integrity."
  type        = string
  sensitive   = true
  default     = "tenant-example-pam-request-secret"
}

variable "pam_request_auth_token" {
  description = "Bearer token for outbound PAM calls."
  type        = string
  sensitive   = true
  default     = "tenant-example-pam-auth-token"
}

variable "coding_agent_id" {
  description = "Primary coding agent ID for targeted pack/policy checks."
  type        = string
  default     = "coding-agent"
}

variable "security_analyst_agent_id" {
  description = "Security analyst agent ID for SIEM-centric controls."
  type        = string
  default     = "security-analyst-agent"
}

variable "fleet_name" {
  description = "Display name for the test fleet managed by this module."
  type        = string
  default     = "tenant-example-governed-fleet"
}

variable "endpoint_id" {
  description = "Endpoint ID used by browser enrollment and baseline endpoint references."
  type        = string
  default     = "tenant-example-endpoint"
}

variable "register_endpoint_for_scoped_key_tests" {
  description = "Register a Terraform-managed endpoint (bound to the module fleet) and use it for scoped key tests."
  type        = bool
  default     = false
}

variable "registered_endpoint_id" {
  description = "Endpoint ID to register when register_endpoint_for_scoped_key_tests is enabled."
  type        = string
  default     = "tenant-example-scoped-key-endpoint"
}

variable "registered_endpoint_hostname" {
  description = "Hostname to register for the Terraform-managed endpoint."
  type        = string
  default     = "scoped-key-endpoint.example.com"
}

variable "registered_endpoint_environment" {
  description = "Environment to set on the Terraform-managed endpoint."
  type        = string
  default     = "dev"
}

variable "registered_endpoint_agent_ids" {
  description = "Agent IDs bound to the Terraform-managed endpoint (used for scoped key tests)."
  type        = list(string)
  default     = ["coding-agent"]
}

variable "policy_sync_timeout_seconds" {
  description = "Timeout for policy sync completion polling."
  type        = number
  default     = 240
}

variable "policy_sync_poll_interval_seconds" {
  description = "Polling interval for policy sync completion checks."
  type        = number
  default     = 5
}

variable "enable_policy_sync" {
  description = "Trigger thoth_policy_sync during apply. Set true only when Enforcer policy sync is configured."
  type        = bool
  default     = false
}

variable "report_days" {
  description = "Window (days) used for governance report data sources."
  type        = number
  default     = 7
}

variable "cost_rate_per_1k" {
  description = "Default token cost rate used by governance cost report reads."
  type        = number
  default     = 0.002
}

variable "enable_airs_snapshot_probe" {
  description = "Read unified AIRS snapshot data source outputs (requires completed AIRS reports to exist)."
  type        = bool
  default     = false
}

variable "evidence_backfill_limit" {
  description = "Maximum behavioral events scanned by evidence backfill action."
  type        = number
  default     = 200
}

variable "enable_evidence_backfill" {
  description = "Trigger thoth_evidence_backfill during apply. Set true only when the governance evidence backfill endpoint is available."
  type        = bool
  default     = false
}

variable "evidence_backfill_include_blocked_events" {
  description = "Include blocked decisions when backfilling governance evidence."
  type        = bool
  default     = true
}

variable "evidence_backfill_integration_id" {
  description = "Optional integration ID stamped on generated evidence records."
  type        = string
  default     = "tenant-example-terraform"
}

variable "evidence_backfill_dry_run" {
  description = "Run evidence backfill in preview mode without writing evidence."
  type        = bool
  default     = true
}

variable "decision_field_backfill_limit" {
  description = "Maximum rows scanned by decision-field backfill action."
  type        = number
  default     = 500
}

variable "decision_field_backfill_window_hours" {
  description = "Trailing lookback window in hours for decision-field backfill."
  type        = number
  default     = 720
}

variable "decision_field_backfill_include_blocked_events" {
  description = "Include blocked decisions when patching normalized decision fields."
  type        = bool
  default     = true
}

variable "decision_field_backfill_dry_run" {
  description = "Run decision-field backfill in preview mode without mutating rows."
  type        = bool
  default     = true
}

variable "enable_agent_endpoint_key_tests" {
  description = "Create agent/endpoint scoped API keys in addition to fleet key."
  type        = bool
  default     = false
}

variable "scoped_key_agent_id" {
  description = "Explicit agent ID for thoth_agent_api_key tests. If empty, module can infer from registered endpoint agent_ids."
  type        = string
  default     = ""
}

variable "scoped_key_endpoint_id" {
  description = "Explicit endpoint ID for thoth_endpoint_api_key tests. If empty, module can infer from registered endpoint."
  type        = string
  default     = ""
}

variable "enable_mcp_vendor_registry_tests" {
  description = "Manage MCP vendor registry entries for provider validation coverage."
  type        = bool
  default     = true
}

variable "enable_mcp_catalog_verify_test" {
  description = "Run MCP grants-derived catalog verification resource coverage."
  type        = bool
  default     = true
}

variable "mcp_catalog_verify_human_principal" {
  description = "Human principal used in MCP catalog verification probe."
  type        = string
  default     = "security-analyst@example.com"
}

variable "mcp_catalog_verify_human_groups" {
  description = "Human groups passed to MCP catalog verification probe."
  type        = list(string)
  default     = ["security-engineers@example.com"]
}

variable "mcp_inventory_report_window_hours" {
  description = "Lookback window in hours for MCP inventory report data source coverage."
  type        = number
  default     = 168
}

variable "enable_mcp_registry_report_data_sources" {
  description = "Enable MCP vendor list and inventory report data source probes; disable for older GovAPI deployments that do not support MCP GET routes yet."
  type        = bool
  default     = false
}

variable "enable_model_router_settings" {
  description = "Enable model router settings in governance configuration."
  type        = bool
  default     = true
}

variable "mdm_provider_name" {
  description = "MDM provider slug for integration coverage tests."
  type        = string
  default     = "jamf"
}

variable "enable_mdm_provider" {
  description = "Enable MDM provider resource management."
  type        = bool
  default     = false
}

variable "mdm_base_url" {
  description = "MDM API base URL."
  type        = string
  default     = "https://jamf.example.com"
}

variable "mdm_client_id" {
  description = "MDM OAuth client ID."
  type        = string
  default     = "tenant-example-jamf-client"
}

variable "mdm_client_secret" {
  description = "MDM OAuth client secret."
  type        = string
  sensitive   = true
  default     = "tenant-example-jamf-secret"
}

variable "run_mdm_sync" {
  description = "Trigger an MDM sync job as part of apply."
  type        = bool
  default     = false
}

variable "enable_approval_decision_test" {
  description = "Enable approval decision resource coverage (requires an existing approval ID)."
  type        = bool
  default     = false
}

variable "approval_decision_id" {
  description = "Existing approval request ID to resolve when approval decision test is enabled."
  type        = string
  default     = ""
}

variable "approval_decision" {
  description = "Decision sent to thoth_approval_decision when enabled."
  type        = string
  default     = "approve"

  validation {
    condition     = contains(["approve", "deny", "approved", "blocked"], var.approval_decision)
    error_message = "approval_decision must be one of: approve, deny, approved, blocked."
  }
}

variable "run_id" {
  description = "Operator-controlled trigger value to force re-run resources."
  type        = string
  default     = "tenant-example-bootstrap-v1"
}
