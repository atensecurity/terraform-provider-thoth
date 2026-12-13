output "tenant_id" {
  description = "Tenant configured by this module."
  value       = var.tenant_id
}

output "regulatory_pack_ids" {
  description = "Resolved SOC2/HIPAA pack IDs used for assignment."
  value       = local.regulatory_pack_ids
}

output "policy_bundle_ids" {
  description = "Policy bundle identifiers created for the example tenant."
  value = {
    dlp              = thoth_policy_bundle.example_dlp.id
    coding_integrity = thoth_policy_bundle.example_coding_integrity.id
    security_analyst = thoth_policy_bundle.example_security_analyst.id
  }
}

output "billing_overage_cap" {
  description = "Billing cap and tier metadata returned by thoth_billing_overage_cap."
  value = {
    overage_cap_usd   = thoth_billing_overage_cap.example.overage_cap_usd
    active_tier       = thoth_billing_overage_cap.example.active_tier
    last_applied_at   = thoth_billing_overage_cap.example.updated_at
    pricing_blob_json = thoth_billing_overage_cap.example.response_json
  }
}

output "fleet" {
  description = "Fleet and scoped key state used for provider coverage checks."
  value = {
    fleet_id             = thoth_fleet.example.fleet_id
    fleet_api_key_id     = thoth_fleet_api_key.fleet_read.key_id
    fleet_api_key_prefix = thoth_fleet_api_key.fleet_read.prefix
  }
  sensitive = true
}

output "scoped_key_targets" {
  description = "Effective endpoint/agent IDs used for scoped key resource tests."
  value = {
    register_endpoint_for_scoped_key_tests = var.register_endpoint_for_scoped_key_tests
    effective_agent_id                     = local.effective_scoped_key_agent_id
    effective_endpoint_id                  = local.effective_scoped_key_endpoint_id
    registered_endpoint_id = var.register_endpoint_for_scoped_key_tests ? try(
      thoth_endpoint.scoped_key_target[0].endpoint_id,
      ""
    ) : ""
  }
}

output "governance_runtime_status_json" {
  description = "Current runtime status payload from governance runtime data source."
  value       = data.thoth_governance_runtime_status.dev.response_json
}

output "governance_reports_overview_json" {
  description = "Overview report payload for operator storytelling."
  value       = data.thoth_governance_reports_overview.overview.response_json
}

output "governance_day7_report_json" {
  description = "Day-7 AIRS report payload JSON for investor/demo narratives."
  value       = data.thoth_governance_day7_report.day7.response_json
}

output "governance_cost_report_json" {
  description = "Governance cost payload with token-spend metrics."
  value       = data.thoth_governance_cost_report.cost.response_json
}

output "airs_latest_governance_snapshot_json" {
  description = "Unified AIRS governance snapshot projection when enabled."
  value       = var.enable_airs_snapshot_probe ? data.thoth_report_data.latest_governance[0].response_json : ""
}

output "airs_post_approval_gap_json" {
  description = "Post-approval gap projection from unified AIRS report data source when enabled."
  value       = var.enable_airs_snapshot_probe ? data.thoth_report_data.latest_post_approval_gap[0].response_json : ""
}

output "evidence_backfill_summary" {
  description = "Evidence backfill action execution stats."
  value = var.enable_evidence_backfill ? {
    execution_id      = thoth_evidence_backfill.recent[0].id
    dry_run           = thoth_evidence_backfill.recent[0].dry_run
    examined          = thoth_evidence_backfill.recent[0].examined
    candidates        = thoth_evidence_backfill.recent[0].candidates
    created           = thoth_evidence_backfill.recent[0].created
    would_create      = thoth_evidence_backfill.recent[0].would_create
    skipped_existing  = thoth_evidence_backfill.recent[0].skipped_existing
    evidence_ids_json = thoth_evidence_backfill.recent[0].evidence_ids_json
    executed_at       = thoth_evidence_backfill.recent[0].executed_at
  } : null
}

output "decision_field_backfill_summary" {
  description = "Decision-field backfill action execution stats."
  value = {
    execution_id                 = thoth_decision_field_backfill.recent.id
    dry_run                      = thoth_decision_field_backfill.recent.dry_run
    examined                     = thoth_decision_field_backfill.recent.examined
    candidates                   = thoth_decision_field_backfill.recent.candidates
    updated                      = thoth_decision_field_backfill.recent.updated
    would_update                 = thoth_decision_field_backfill.recent.would_update
    skipped_no_change            = thoth_decision_field_backfill.recent.skipped_no_change
    patched_violation_id         = thoth_decision_field_backfill.recent.patched_violation_id
    patched_decision_reason_code = thoth_decision_field_backfill.recent.patched_decision_reason_code
    patched_authorization        = thoth_decision_field_backfill.recent.patched_authorization_decision
    patched_enforcement_trace_id = thoth_decision_field_backfill.recent.patched_enforcement_trace_id
    patched_decision_evidence    = thoth_decision_field_backfill.recent.patched_decision_evidence
    patched_deepllm_enrichment   = thoth_decision_field_backfill.recent.patched_deepllm_enrichment
    row_ids_json                 = thoth_decision_field_backfill.recent.row_ids_json
    executed_at                  = thoth_decision_field_backfill.recent.executed_at
  }
}

output "approval_decision_probe" {
  description = "Approval decision resource execution details when enabled."
  value = var.enable_approval_decision_test && local.approval_decision_id != "" ? {
    approval_id = thoth_approval_decision.manual_probe[0].approval_id
    decision    = thoth_approval_decision.manual_probe[0].decision
    status      = thoth_approval_decision.manual_probe[0].status
    reason      = thoth_approval_decision.manual_probe[0].reason
    resolved_by = thoth_approval_decision.manual_probe[0].resolved_by
  } : null
}

output "pending_approval_probe" {
  description = "Pending approval queue probe used to auto-target approval decision tests."
  value = {
    pending_total                  = data.thoth_approvals.pending.total
    auto_selected_approval_id      = local.auto_approval_decision_id
    effective_approval_decision_id = local.approval_decision_id
  }
}

output "mcp_surface_probe" {
  description = "MCP vendor registry, inventory report, and catalog verification probe outputs."
  value = {
    vendor_registry_tests_enabled   = var.enable_mcp_vendor_registry_tests
    mcp_report_data_sources_enabled = var.enable_mcp_registry_report_data_sources
    catalog_verify_test_enabled     = var.enable_mcp_catalog_verify_test
    managed_vendor_ids = var.enable_mcp_vendor_registry_tests ? concat(
      [for v in thoth_mcp_vendor.openai : v.vendor_id],
      [for v in thoth_mcp_vendor.partner_api : v.vendor_id],
    ) : []
    approved_vendors_total = var.enable_mcp_registry_report_data_sources ? try(
      data.thoth_mcp_vendors.registry_approved[0].total,
      0,
    ) : 0
    all_vendors_total = var.enable_mcp_registry_report_data_sources ? try(
      data.thoth_mcp_vendors.registry_all[0].total,
      0,
    ) : 0
    inventory_total_endpoints = var.enable_mcp_registry_report_data_sources ? try(
      data.thoth_mcp_inventory_report.weekly[0].total,
      0,
    ) : 0
    inventory_unapproved_calls = var.enable_mcp_registry_report_data_sources ? try(
      data.thoth_mcp_inventory_report.weekly[0].unapproved_calls,
      0,
    ) : 0
    inventory_response_json = var.enable_mcp_registry_report_data_sources ? try(
      data.thoth_mcp_inventory_report.weekly[0].response_json,
      "",
    ) : ""
    catalog_verify = var.enable_mcp_catalog_verify_test ? {
      policy_count        = thoth_mcp_catalog_verify.security_engineer[0].policy_count
      allowed_tools_count = thoth_mcp_catalog_verify.security_engineer[0].allowed_tools_count
      blocked_tools_count = thoth_mcp_catalog_verify.security_engineer[0].blocked_tools_count
      verified_at         = thoth_mcp_catalog_verify.security_engineer[0].verified_at
      response_json       = thoth_mcp_catalog_verify.security_engineer[0].response_json
    } : null
  }
}

output "provider_coverage_summary" {
  description = "Concise summary of resources and data surfaces exercised by this module."
  value = {
    resources_tested = [
      "thoth_billing_overage_cap",
      "thoth_governance_settings",
      "thoth_webhook_settings",
      "thoth_webhook_test(optional)",
      "thoth_siem_settings",
      "thoth_pam_settings",
      "thoth_mdm_provider",
      "thoth_mdm_sync(optional)",
      "thoth_browser_provider",
      "thoth_browser_policy",
      "thoth_browser_enrollment",
      "thoth_evidence_backfill(optional)",
      "thoth_decision_field_backfill",
      "thoth_policy_bundle (OPA/CEDAR)",
      "thoth_approval_decision(optional)",
      "thoth_pack_assignment",
      "thoth_pack_assignment_bulk",
      "thoth_policy_sync(optional)",
      "thoth_fleet",
      "thoth_endpoint(optional)",
      "thoth_fleet_api_key",
      "thoth_agent_api_key(optional)",
      "thoth_endpoint_api_key(optional)",
      "thoth_mcp_vendor(optional)",
      "thoth_mcp_catalog_verify(optional)",
    ]
    data_sources_tested = [
      "thoth_approvals",
      "thoth_governance_packs",
      "thoth_governance_pack_rules",
      "thoth_governance_pack_rule_versions",
      "thoth_effective_policy_bundles",
      "thoth_governance_runtime_status",
      "thoth_governance_tools",
      "thoth_governance_feed",
      "thoth_governance_evidence_slos",
      "thoth_governance_reports_overview",
      "thoth_governance_day7_report",
      "thoth_governance_cost_report",
      "thoth_report_data(optional)",
      "thoth_api_key_metrics",
      "thoth_api_keys",
      "thoth_mcp_vendors(optional)",
      "thoth_mcp_inventory_report(optional)",
    ]
  }
}
