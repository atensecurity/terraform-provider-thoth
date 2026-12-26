---
page_title: "thoth_governance_settings Resource"
subcategory: "Governance"
description: |-
  Manages tenant governance policy settings.
---

# thoth_governance_settings

Manages tenant compliance declarations, risk policy, secret broker controls, and model routing.

`compliance_profile` and `regulatory_regimes` select legacy onboarding packs. Their implicit
SOC 2 default never activates executable compliance. Set `declared_regulatory_regimes` and
an explicit `compliance_enforcement_mode` to govern every current and future tenant agent.
This extends the existing settings resource while keeping legacy pack behavior separate.

## Example Usage

```terraform
resource "thoth_governance_settings" "assessment" {
  declared_regulatory_regimes  = ["fedramp", "cmmc_l1", "iso_27001"]
  compliance_enforcement_mode = "observe"
}
```

Accepted names are `soc2`, `hipaa`, `gdpr`, `fedramp`, `sec_cftc`, `finra`, `cmmc_l1`,
`iso_27001`, `iso_42001`, and `hitech`. Case, whitespace, `_`, `-`, and `/` separators
are ignored; input spellings remain in Terraform state. HITECH and HIPAA are separate
regimes. Unknown names and equivalent duplicates are plan-time errors.

`compliance_coverage`, `canonical_regimes`, `regimes_without_controls`, and release hashes
are known in the first plan when the declaration is known. Coverage is an author
classification, not an assessor-approved mapping or a claim of regulatory conformance.
ISO 27001, ISO 42001, and HITECH currently have no executable controls. Their coverage
gaps remain visible in both modes and add no per-action restriction.

Observe records advisory findings without relaxing or adding to independent authorization.
Changing `compliance_enforcement_mode` to `enforce` adds non-grantable compliance
restrictions for all tenant agents within 1000 ms. Evidence-based `UNRESOLVED` findings
block in enforce mode; structural gaps do not. Review evidence gaps and observe findings
before changing mode. An enforcement warning accompanies the plan diff.

Apply first verifies that the running enforcer matches the provider's catalogue and
evaluator identities and that atomic declaration history is supported. A mismatch or
unavailable capability fails before any settings mutation. Reconcile provider and server
versions and create a new plan before retrying.

Omitting a declaration that was never managed preserves any external declaration.
Removing a previously managed declaration (or setting `[]` and removing its mode) clears
it using its prior revision. Removing mode while leaving regimes active is an error.
Destroy clears only the managed declaration and mode, preserving legacy settings; a
legacy-only resource destroy is a no-op. Stale revisions fail without overwriting a newer
declaration. Import does not adopt an external compliance declaration automatically;
add explicit declaration and mode configuration to take ownership.

`extra_settings_json` cannot contain executable compliance fields, revision controls,
identity hashes, or coverage fields. Use the typed attributes so the plan remains accurate.

### Changes made with an API key

Run with an organisation API key, a change that loosens the declaration, the tool risk overrides, MCP control
(set through `extra_settings_json`), the secret broker or the model router is not applied. Thoth holds it until a signed-in org admin approves it with a
fresh second factor, and the apply fails with an error that names the setting and the pending change ("Compliance
declaration change awaits an admin's approval (<id>)", or "Tool risk overrides ..." or "MCP control ..."). An apply
that loosens more than one of them is refused (`settings_change_split`): apply each change on its own. No state is set, and nothing else in the
same apply is written either. Running apply again before the approval returns the same pending change; after the
approval, the next plan refreshes the declaration and shows no difference for it.

| Change | With an API key |
| --- | --- |
| Remove a declared regime, or clear the declaration | Held for an admin |
| `enforce` to `observe` (or clearing an enforced declaration) | Held for an admin |
| A first declaration, an added regime, `observe` to `enforce`, or no change | Applied at once |
| `tool_risk_overrides`: a tool's tier lowered, an override that raised a tool above the tier its name gives removed, a first override below that tier, or a value Thoth does not know (`low`, `medium`, `high` and `critical` are known) | Held for an admin |
| `tool_risk_overrides`: a tier raised, an override that lowered a tool removed, or no change | Applied at once |
| `mcp_control`: turned off, `observe_only` on, `pass_through_approved` on, or an approved host pattern no current one covers (a new host, or a wider wildcard) | Held for an admin |
| `mcp_control`: toward enforcement, fewer approved hosts, a name a current wildcard covers, or no change | Applied at once |
| `secret_broker_*`: a new or wider allowed host, the host list emptied, any change to the auth bindings (other than an `id`), strict endpoint mode or failing on a missing secret turned off, turning the broker on or off, another provider | Held for an admin |
| `model_router_*`: turned off, a provider or model added to an allowlist or a list emptied, a failover provider that can take requests, a default that lets requests naming none through where they were blocked or sends them where no one chose | Held for an admin |
| `secret_broker_*` or `model_router_*`: narrowed, or no change | Applied at once |

`terraform destroy` of a managed declaration clears it, so with a key it warns that the clear awaits an admin's
approval and stops managing the declaration; the stored declaration stays until a person approves. An admin approves
with `thothctl settings changes approve <id>` signed in, or through the configuration MCP server
(`preview_settings_change_decision`).

See `examples/compliance-activation/` for the full example and actual local fixture plan
outputs, including the observe-to-enforce diff. The fixture never contacts a real tenant.

<!-- schema generated by tfplugindocs -->
### Secret broker

The `secret_broker_*` attributes set how Thoth releases a stored secret to a governed call. The
settings hold references to secrets, never the secrets: each binding's `secret_ref` names a stored
secret (for example `aws-sm://...`), and a value that looks like a credential is refused.

```terraform
resource "thoth_governance_settings" "broker" {
  secret_broker_enabled  = true
  secret_broker_provider = "aws_secrets_manager"
  secret_broker_allowed_hosts = ["api.example.com"]
  secret_broker_auth_bindings_json = jsonencode([{
    id          = "crm"
    host_pattern = "api.example.com"
    header      = "Authorization"
    secret_ref  = "aws-sm:///<prefix>/<workspace>/secret-broker/crm"
    prefix      = "Bearer "
    agent_ids   = ["crm-agent"]
    tools       = ["crm.read"]
  }])
}
```

A binding with no `agent_ids` or `tools` applies to every agent and tool on its host. An MCP gateway
is released a binding only if it also sets `upstream` (the gateway upstream's name: letters, digits, `-` or `_`,
no `__`) equal to the request's upstream, and lists `agent_ids` and `tools` explicitly. A binding
with either is released only to a request that names a matching agent and tool. The server
lower-cases hosts and sorts and de-duplicates `agent_ids` and `tools`; the configured text is kept
in state when it says the same thing. Fields of the stored settings that this resource does not
model are kept on apply. Leave `secret_broker_fail_on_missing_secret` unset to keep the proxy's
default (refuse when the broker is on). The proxy ignores a workspace `false`; only
`THOTH_SECRET_BROKER_FAIL_ON_MISSING_SECRET=false` on the machine turns fail-closed off.

## Schema

### Optional

- `compliance_enforcement_mode` (String) Required with a nonempty declaration: observe evaluates and records advisory findings while preserving independent authorization; enforce adds non-grantable restrictions for DENY, STEP_UP and evidence-based UNRESOLVED. Changing mode affects every tenant agent within 1000 ms. Structurally unserved regimes report coverage gaps and add no action restriction.
- `compliance_profile` (String) Compliance profile (soc2, healthcare, financial, public_sector, privacy, ai_governance).
- `declared_regulatory_regimes` (Set of String) Explicit executable compliance declaration for all current and future tenant agents. Case and separators are ignored. Removing a managed declaration or setting [] clears it. Legacy profile defaults never activate this binding.
- `extra_settings_json` (String) Additional JSON object merged into the outgoing settings payload for forward compatibility.
- `model_router_allowed_models` (List of String) Allowed model names allowlist.
- `model_router_allowed_providers` (List of String) Allowed model providers allowlist.
- `model_router_default_model` (String) Default model name.
- `model_router_default_provider` (String) Default model provider.
- `model_router_enabled` (Boolean) Enable model routing policy controls.
- `model_router_failover_providers` (List of String) Failover provider order.
- `regulatory_regimes` (List of String) Explicit regulatory regimes for onboarding baseline auto-pack loading (for example: soc2, hipaa, gdpr, fedramp, sec_cftc). Legacy packs only; defaults to SOC2 when unset. Does not activate executable compliance.
- `secret_broker_allowed_hosts` (List of String) Allowed host patterns for secret broker.
- `secret_broker_auth_bindings_json` (String) JSON array of auth binding objects. Each has host_pattern, header, secret_ref (a reference to a stored secret, never the credential) and prefix (keep any trailing space, for example "Bearer "). A binding may also have id (a stable label for audit records), agent_ids and tools (lists that limit the binding to those agents and tools; with neither, it applies to every agent and tool on its host) and upstream (the MCP gateway upstream the binding is for: a gateway is released a binding only when its agent_ids and tools are explicit and its upstream equals the request's upstream).
- `secret_broker_enabled` (Boolean) Enable secret broker policy enforcement.
- `secret_broker_fail_on_missing_secret` (Boolean) Fail governed calls when a referenced secret is unavailable. Leave it unset for the proxy default, which refuses the call when the broker is on. A false here is stored, but the proxy ignores a workspace false: only THOTH_SECRET_BROKER_FAIL_ON_MISSING_SECRET=false on the machine turns fail-closed off.
- `secret_broker_provider` (String) Secret broker provider slug.
- `secret_broker_strict_endpoint_mode` (Boolean) Require endpoint registration for secret resolution.
- `shadow_critical` (String, Deprecated) Has no effect. Thoth uses its own built-in defaults for agents that are not registered. Remove shadow_low, shadow_medium, shadow_high and shadow_critical; no decision changes.
- `shadow_high` (String, Deprecated) Has no effect. Thoth uses its own built-in defaults for agents that are not registered. Remove shadow_low, shadow_medium, shadow_high and shadow_critical; no decision changes.
- `shadow_low` (String, Deprecated) Has no effect. Thoth uses its own built-in defaults for agents that are not registered. Remove shadow_low, shadow_medium, shadow_high and shadow_critical; no decision changes.
- `shadow_medium` (String, Deprecated) Has no effect. Thoth uses its own built-in defaults for agents that are not registered. Remove shadow_low, shadow_medium, shadow_high and shadow_critical; no decision changes.
- `tool_risk_overrides` (Map of String) Tool-specific risk tier overrides.

### Read-Only

- `canonical_regimes` (Set of String) Canonical declared regimes. Known during planning for known declarations.
- `compliance_catalogue_sha256` (String) Pinned catalogue identity. Apply fails before mutation if the running catalogue differs.
- `compliance_coverage` (Attributes Map) Per-regime author classifications from the pinned executable catalogue, available before first apply. These counts are not a regulatory conformance assessment. (see [below for nested schema](#nestedatt--compliance_coverage))
- `compliance_evaluator_sha256` (String) Pinned evaluator identity, checked before mutation.
- `compliance_revision` (Number) Revision used for optimistic concurrency. A stale apply or destroy fails without replacing a newer declaration.
- `id` (String) Terraform resource identifier (tenant ID).
- `propagation_max_ms` (Number) Maximum positive cache lifetime for declaration changes: 1000 milliseconds.
- `regimes_without_controls` (Set of String) Declared regimes with no executable controls. These are coverage gaps, never a clean result or a per-action restriction.
- `tenant_id` (String) Tenant ID resolved from provider configuration.
- `updated_at` (String) Last update timestamp returned by GovAPI.

<a id="nestedatt--compliance_coverage"></a>
### Nested Schema for `compliance_coverage`

Read-Only:

- `enforced` (Number) Action-time controls with executable predicates.
- `evidence_gap` (Number) Controls classified as evidence gaps.
- `not_action_time` (Number) Controls outside action-time enforcement.
- `total` (Number) Total classified controls.




## Import

```shell
terraform import thoth_governance_settings.assessment tenant-id
```
