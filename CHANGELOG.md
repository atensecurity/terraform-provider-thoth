# Changelog

All notable changes to `terraform-provider-thoth` are documented in this file.

## Unreleased

## 0.1.26 - 2026-12-09

Requires platform: v0.6.50

The new resources and data sources need platform v0.6.50 or later. Against an older platform they fail with the
server's 404 and the plan stops; nothing else in the provider depends on the newer platform.

Upgrading from 0.1.25 changes no existing resource or data source: no attribute was added, removed or renamed on
one, so `terraform plan` after the upgrade shows no difference and no replacement for resources already in state.

### Changed

- **Creating keys with an API key needs the `key_issuer` permission (platform v0.6.50).** A provider run authenticated
  with an API key now needs that key to hold the new `key_issuer` permission to create keys with
  `thoth_agent_api_key`, `thoth_fleet_api_key` and `thoth_endpoint_api_key`. The keys it creates cannot hold `read` or
  `write` unless it holds them, cannot hold `key_issuer`, and cannot outlive it. A signed-in administrator
  (`use_thothctl_session`) is not affected. This is the platform's rule, not the provider's: it applies to every
  provider version, and the provider sends the same requests as before. Keys already in state are untouched, so
  `terraform plan` shows nothing; what changes is a later create or replacement, which is refused with
  `key_issuer_required` (or `key_exceeds_issuer`, `key_outlives_issuer`). A key that was already creating keys keeps
  doing so for 90 days. To keep automation working, have a signed-in org admin create an issuer key and give it to
  the provider: `thothctl api-keys create --organization --permission write --permission key_issuer`.

### Added

- `thoth_agent_baseline_settings` sets what a deviation from an agent's accepted behavioural baseline does:
  `deviation_mode` (`off`, `observe`, `enforce`) and `deviation_action` (`hold`, `deny`). It is the one baseline
  change an API key may make. Accepting and declining a baseline, and starting or stopping a window, are a
  person's steps and have no attribute: apply it once a person has accepted a revision (or during a drift review);
  before that, it fails and says so. Destroying it returns the settings to `observe` and `hold`. Import with the
  agent ID.
- `thoth_agent_baseline` data source reads an agent's baseline read-only: its state, revisions, deviation
  settings, the open window's counts and, with `include_report`, the report and its hash.
- `thoth_tool_class_recommendations` data source reads Thoth's advisory recommendations for an agent's tools,
  computed from what its recorded calls did: which tools only read and could be confirmed as reads, which need a
  look, and what confirming the reads would have stopped holding. Read-only: it declares no class, writes no rule and
  has no attribute that accepts a recommendation, because confirming a class is a person's step through the
  previewed flow. Tool names and reasons are untrusted data. A missing or invisible agent and a read that times out
  are errors, and a truncated tool list is a warning.
- `thoth_proposals` data source reads the proposals Thoth keeps (its remembered tool-class recommendations, each with
  a stable id, a state and the decision a person made), filtered by `agent_id`, `state`, `include_queued` and `limit`.
  Read-only: it has no attribute that accepts, declines or snoozes a proposal, because those are a signed-in person's
  steps through the previewed flow and the server refuses them to an API key. Tool names, servers and reasons are
  untrusted data and stay inside `items_json`; the person who decided is left out of the state. A truncated list and
  a stale answer are warnings, and a server without the route says so.
- `thoth_org_floor` resource manages the organisation enforcement floor: `floor_mode = "enforce"` makes every
  agent enforce unless a live exception names it, and `observe` means no floor. Mode only. A run authenticated by an API key
  can only tighten it: it can turn the floor on or keep it. Lowering it, removing it, and adding or lengthening an exception
  need a signed-in org admin with a recent second factor, so the provider refuses a key's lowering at plan time and says how
  to run as a signed-in admin (`use_thothctl_session`, `thothctl auth step-up`). Destroying it removes the layer, so a key's
  destroy of an enforce floor is refused, the resource stays in state and the floor stays in place (the plan warns first). A
  write names the revision it read (`expected_revision`), so it is refused with a conflict if the floor changed in between,
  and turning the floor on sets the mode only (`floor_only`): Thoth keeps the saved exceptions as they are. A plan that
  matches writes nothing, so it leaves no audit entry. Exceptions are read-only in this release: shown in `exceptions`,
  never created or changed from Terraform. Import with the tenant ID. The dashboard, `thothctl org floor` (0.4.3 or later)
  and the MCP server manage the same floor, and a change made there shows in the next plan.
  Not available: declaring an exception as code, and a "pending until a person approves" flow for an exception or any
  other loosening declared as code. Both are planned. Today a key's loosening is refused, not held for approval.
  Delegation and team layers are not part of this resource.
- `thoth_org_floor` data source reads the floor and its exceptions (status, expiry, approver), read-only. A workspace that never set a
  floor reads as `observe`, `configured = false`.
- `thoth_effective_settings` data source reads what the layered controls resolve to for one registered agent: each setting's value,
  the layer that decided it (`org`, `agent` or `product_default`), whether the agent layer may change it, and why. Today the one
  setting is `enforcement_mode`. Read-only; an agent that is not registered is an error.

### Known limits

- `thoth_tool_classification`: an organization-scoped API key with the `write` permission is treated as an admin and
  needs no second factor, so a Terraform run with such a key can still declare a tool as a `read` today. The floor's
  "a key can only tighten" rule does not cover tool declarations. Write declarations yourself; do not generate them
  from `thoth_tool_class_recommendations` or `thoth_proposals`, which are advice for a person to review.

### Documentation

- The Registry pages for `thoth_agent_api_key`, `thoth_fleet_api_key` and `thoth_endpoint_api_key` now say who may
  create keys, and `thoth_policy_bundle` names the `thothctl governance bundle-changes` commands.

## 0.1.25 - 2026-11-28

Needs the server from production v0.6.39 or later. An older server ignores or refuses the new fields, so a
non-default value would show as drift.

### Changed

- `thoth_policy`: the documentation and descriptions now match the server. Every write through an
  API key waits for a person, an org admin's key included: a new rule starts `pending`, and a change
  to what a live rule matches or does puts it back to `pending`, where Thoth does not enforce it,
  until a signed-in org admin decides it. Because `enabled` is true for anything not disabled, the
  plan shows no difference for a pending rule; the provider now warns when it creates, updates or reads
  a `pending` or `rejected` rule, and `status` shows it. An admin key that re-enables a rule its owner
  wrote is refused with 403, and a promotion to prod always starts pending (with `replace_existing`, the
  live prod rule keeps enforcing until the replacement is approved). Earlier text said only a key
  that was not an org admin's started pending and that turning a rule on needed an org admin's key.
- `thoth_policy_bundle`: a create, update or destroy made with an API key is now held pending by the server until a
  signed-in org admin approves it. The provider stops with a "pending approval" error that names the change id,
  records nothing in state (so `plan` keeps showing the change, and a held destroy keeps the bundle in state), and
  completes without a copy when run again after the approval. Needs a server with policy bundle approval.
- `thoth_policy_exception_review` and `thoth_policy_change_artifact_apply` are refused for an API key (403): a review
  or apply is a signed-in person's decision. Creating a request with `thoth_policy_exception` still works with a key.

### Added

- `thoth_endpoint_api_key`: `kind`, `allowed_agents` and `allowed_tools` issue the runtime key of the
  customer-hosted MCP gateway. `kind` accepts only `mcp_gateway`, which needs `permissions = ["execute"]`
  and both lists (exact agent ids on the endpoint; tools as `<upstream>__<tool>` or a prefix ending in one
  `*`). The rules are the server's, checked at plan time with plan-time errors, so a bad entry stops before a
  key is created. The three attributes replace the key when changed, are read back on refresh and import, and
  keep the configured spelling when the server only lower-cases, de-duplicates or sorts. The secret stays
  sensitive and is returned once. The `thoth_api_keys` data source documents the gateway fields in each row,
  including `needs_reissue`. Needs a server that stores the lists; an older server refuses them. Not added:
  a gateway key cannot be created from the fleet or agent key resources, by design.
- `thoth_governance_settings`: a `secret_broker_auth_bindings_json` binding may set `upstream`, the MCP gateway
  upstream it is for. A gateway is released a binding only when `upstream` equals the request's and
  `agent_ids` and `tools` are explicit. Needs a server that stores the field.
- `thoth_tool_inventory` data source: the workspace's tools with Thoth's advisory recommendation for each
  (risk flags and level, suggested classes, a suggested `STEP_UP` or `BLOCK`, the reasons and a draft rule),
  including tools seen only in recorded decisions such as Claude Code traffic. Read-only: it writes no
  class, rule or decision. Filter with `server` or `needs_classification`. A tool's reported description,
  schema and annotations are left out of `data_json`. Recommendations need an admin credential and a
  server that returns them.
- `thoth_governance_settings`: `secret_broker_auth_bindings_json` documents and round-trips a binding's
  `id`, `agent_ids` and `tools` (limit a binding to named agents and tools; with neither it applies
  to every agent and tool on its host). The server's normalization of the JSON (lower-cased hosts,
  sorted and de-duplicated lists) is no longer reported as an inconsistent result. A prefix keeps its
  trailing space. `secret_broker_fail_on_missing_secret` is sent only when set. Needs a server with
  binding scopes.
- `thoth_data_handling` gains `locked` (default `false`): a one-way lock for a workspace that handles
  protected health information. Locked, arguments and prompts are never kept as sent, and the lock
  cannot be lifted through Terraform or the API. `terraform destroy` leaves a locked workspace
  unchanged and warns. Needs a server that stores the field.
- `thoth_policy` gains `argument_conditions`: up to five numeric checks on a tool's arguments, ANDed
  with the tool match in `rules_json`, for example hold `approve_expense` when `amount` is over 100.
  Each is `argument` (a name or dotted path), `operator` (`gt`, `gte`, `lt`, `lte`, `eq`), `value`
  and an optional `when_missing`. A review or block rule fails closed: a call that omits the
  argument matches, a value that is not a plain number or a key spelled differently (`Amount`) holds
  the call for review. They can equally be written under `argument_conditions` in `rules_json`, but
  not both. Needs a server that applies them (an older one holds the tool for every call).

- `thoth_tenant_approvers` resource: who may approve held actions on a workspace with no Slack
  workspace connected, such as a dedicated deployment. `user_ids` is a set of user IDs from your sign-in provider (at most
  50, each a verified, active organization member); `revision`, `updated_by` and `updated_at` are
  read-only. Saving sends the revision it read, so a concurrent change is refused instead of
  overwritten. Needs `use_thothctl_session` or an admin bearer token: an API key is refused with the
  fix. Destroying it saves an empty list, so nobody can approve until a new list is set. Import by
  tenant ID. Needs a server that serves `settings/approvers`.
- `thoth_data_handling` gains `accept_local_scan` (default `false`), `accepted_scanner_ruleset_hashes`
  (lower-case sha256 hex, at most 20, default none) and `require_client_findings` (default `false`).
  They configure how Thoth treats what a client's own scan reports about argument values the client
  withheld. A report is used only when the workspace accepts local scans and the scanner's ruleset hash
  is on the list, only for the checks it says it ran, and it can only add holds. The report is
  client-asserted, and nothing sends one yet. Destroying the resource turns all three off.

### Fixed

- `thoth_agent` no longer fails after apply with "Provider produced inconsistent result" for
  `display_name`, `owner_email` and `approved_scope`. Thoth's agent read now returns the registration
  it stored; against a server that does not yet, the provider keeps the planned values for the keys the
  read omits instead of replacing them with empty ones. Values the server does return still show drift.

## 0.1.24 - 2026-11-05

Needs the server from production v0.6.32 or later, which adds the recipient-policy endpoint
(evidence packs need v0.6.18 or later, and `after_decline` needs v0.6.29 or later).

### Added

- `thoth_recipient_policy` resource: the outside-recipient guard. `mode` is `observe` (the
  default: Thoth records what it would hold), `enforce` (sends, shares and invitations addressed
  outside the workspace step up for approval) or `off`. `internal_domains` default to the
  workspace's sign-in domains; `allowed_external_domains` cover plain sends to customers and
  partners, never forwards, shares or exports; `allowed_destinations` names non-address targets
  such as `patient-portal`. Destroying the resource restores the defaults. Needs the server from
  production v0.6.32 or later.
- `thoth_evidence_pack` resource: queue a signed evidence pack for a period (the previous calendar
  month by default; at most 31 days, already ended) and wait until it is built. A pack for the same
  period already in progress is adopted. Destroying it only removes it from state; download and
  verify packs with `thothctl evidence pack download` and `thothctl evidence verify --pack`.
- `thoth_evidence_packs` data source: the workspace's packs and their status, without part
  locations.
- `thoth_agent_observe_summary` data source: what enforcing would have held or denied for an agent
  in observe mode, and `ready_to_enforce` with each check (at least 7 days observed, at least 50
  actions in the last 7 days, at most 2% held or denied, nothing denied in the last 3 days). Use it
  in a precondition on `thoth_agent_enforcement`; Thoth never switches an agent itself.
- `thoth_agent_enforcement` gains `after_decline` (`raise`, the default; `stop`; or `quarantine`)
  and `after_decline_minutes` (5 to 1440, default 30): what a person declining one of the agent's
  held actions does. With `raise`, the agent's next actions of the same kind need approval for that
  long, in every session. Needs the server from production
  v0.6.29 or later. Destroying the resource returns it to `raise` for 30 minutes.

### Changed

- Registering an agent (`thoth_agent`) needs an admin on every workspace, not only on the shared
  runtime. Setting `enforcement_mode` while registering also needs a recent second factor when
  the provider acts as a person (`use_thothctl_session`); API keys are exempt, as for
  `thoth_agent_enforcement`. This is enforced by the server from production v0.6.31 or later.

### Security

- Updated `golang.org/x/net` to v0.62.0, a security update.

## 0.1.23 - 2026-10-28

Version 0.1.23 was prepared on 25 October but never published; this release contains it and everything since. Needs the server from production v0.6.13 or later (deployed 28 October 2026) for `thoth_policy`, `thoth_team_member`, `thoth_slack_approvals`, `thoth_model_artifact` and `thoth_org_security_settings`.

### Added

- `thoth_policy` resource: a policy rule in dev or prod, with its type, enforcement,
  `applied_to` and conditions (`rules_json`). A rule created with a key that is not an org admin's
  starts pending until an org admin approves it; `status` shows that and Terraform never approves.
  `enabled = false` turns a rule off. Changing `environment` replaces the rule. Import with
  `environment/policy_id`.
- `thoth_team_member` resource: invite a person, set their role and remove them, on self-serve,
  trial and dedicated workspaces.
- `thoth_slack_approvals` resource: the Slack approvals channel and the reviewers who may approve
  held actions, by email.
- Both need a signed-in admin (`use_thothctl_session`); API-key runs are refused with the fix.
- `use_thothctl_session` (and `thothctl_session_file`): the provider acts as the person signed in
  with `thothctl auth login`, renewing the session as thothctl does and sharing it. Changes that
  need a recent second factor use the proof from `thothctl auth step-up`. Needed for changes that
  belong to a person, such as Slack reviewers and team members; CI/CD keeps using API keys.
- `thoth_model_artifact` resource: registers a model artifact and takes it through Thoth's
  activation gate (`provenance` verification, then `screening` or `waiver_reason`, then
  `activate`). Registration fields cannot change, and activation and waivers cannot be undone;
  Terraform refuses plans that try. Destroying it keeps the artifact and its evidence in Thoth.
- `thoth_model_artifacts` data source: lists registered artifacts, optionally by lifecycle status.
- `thoth_org_security_settings` resource: sign-in security for the workspace. `require_mfa`
  asks every sign-in session (dashboard, thothctl, MCP) for a second factor;
  `session_timeout_minutes` (15 to 43200, default 720) limits how long a sign-in lasts; and
  `ip_allowlist` restricts the networks people and API keys may connect from. GovAPI enforces
  all three. Destroying the resource removes the policy. Ranges must be written in canonical
  CIDR form, and the allowlist must include the address the Terraform run connects from.
- `thoth_agent` resource: registers an agent (`agent_id`, `display_name`, `owner_email`,
  `approved_scope`) and reads back its `status`. It never sets the mode (`thoth_agent_enforcement`)
  or changes a quarantine. Destroying it only removes it from state: Thoth keeps registrations
  with their decision history.

### Changed

- `thoth_policy_change_artifact_apply`: GovAPI now refuses to apply the same policy twice (409; a
  policy regenerated by a second review can be applied) and requires a plan with policy bundles,
  since applying publishes one.
- `thoth_policy_exception.hold_token` is sensitive and write-only. Thoth no longer returns hold
  tokens from the exception API, since a hold token is a credential, so reads keep the
  configured value instead of planning a replacement.

## 0.1.22 - 2026-10-24

### Added

- `thoth_siem_decision_stream` resource: which enforcement decisions are sent to the
  workspace's SIEM destination. `decisions` is `non_allow` (holds and blocks, the
  default) or `all`, with `allow_sample_rate` for `ALLOW`s. Needs `thoth_siem_settings`
  first; destroying the resource turns the stream off.
- `thoth_tool_classification` gains optional `target_sensitivity` (`public`, `internal`,
  `confidential`, `restricted`) and `acting_privilege` (`standard`, `elevated`, `admin`),
  sent with each decision in the SIEM decision stream. They are sent to the API only
  when set (or to clear a value you removed), so configurations without them work
  against older APIs.
- `thoth_agent_enforcement` resource: an agent's mode, `observe` (Thoth records what
  enforcing would decide and allows the action) or `enforce`, with `high_risk_action`
  (`hold` or `deny`). Destroying it returns the agent to `enforce`.

## 0.1.21 - 2026-10-24

### Added

- `thoth_data_handling` resource: what Thoth keeps of your agents' tool arguments
  (`store`, `hash`, `redact` or `drop`) and prompts, model output and tool results
  (`store`, `hash` or `drop`). The defaults are `hash` and `drop`, and destroying the
  resource returns the workspace to them. Needs a Thoth API with the data-handling
  endpoint.
- `thoth_decisions` data source: recorded enforcement decisions, newest first, filtered by
  outcome, agent, tool, reason code, matched rule and time window. Reads up to
  `max_results` (default 100, at most 1,000) and sets `truncated` when more matched.

## 0.1.20 - 2026-10-23

### Fixed

- A trial or self-serve workspace (a 32-character workspace ID as `tenant_id`) now
  reaches `https://api.atensecurity.com` when `api_base_url` is omitted. Before, the
  provider derived `https://grid.<workspace-id>.atensecurity.com`, which exists only
  for dedicated tenants. Dedicated tenants are unchanged.

## 0.1.19 - 2026-10-19

### Added

- `thoth_tool_classification` accepts an optional `agent_id` to scope a tool
  declaration to one agent. Omitting it keeps tenant-wide authority; changing
  the scope replaces the declaration.

### Fixed

- Webhook, SIEM and PAM resources preserve the configured secret in Terraform
  state when the service returns `[redacted credential]`, preventing permanent
  drift and repeated secret writes. Imports leave redacted secrets unset;
  configure a replacement credential explicitly when managing an imported
  resource.

## 0.1.18 - 2026-10-18

### Added

- `thoth_pack_assignment` accepts the governance profiles `safe-default`,
  `coding-agent`, `finance-operations` and `customer-support` as `pack_id`.
  A profile gives an agent a starter policy built on confirmed tool classes
  and named rules, without writing rules.
- `profile_version` pins the profile version. While it is set, the provider
  approves profile changes made through this resource, including a new
  `profile_version`; Terraform review is the approval step.
- `profile_parameters_json` sets the paid-plan profile parameters:
  `payment_approval_amount_usd` (default 10000), `refund_approval_amount_usd`
  (default 5000) and `approved_remote_hosts` (exact host names, default none).

### Upgrade note

Profiles need a Thoth service with agent profiles. Trial tenants can choose one
profile and cannot set parameters; paid-only features return "available on paid
plans". Removing a profile assignment returns the agent to `safe-default`, and
`safe-default` itself cannot be removed. Compliance pack assignments are
unchanged.

## 0.1.17 - 2026-10-16

### Added

- `thoth_tool_classification` declares the reviewed effects of one exact tool
  name (`read`, `write`, `delete`, `execute`, `export`, `external_call`,
  `bulk_operation`, `credential_access`, `sensitive_data_access`). The enforcer
  classifies calls to that tool from the declaration; request bodies cannot set
  classes, and exact-action declarations still take precedence. Wildcards are
  refused. Changes require a tenant admin, or an approver when the tenant has no
  admin, and govern decisions within 5 seconds.

### Security

- Updated indirect dependencies, including `golang.org/x/net` 0.58.0 to 0.60.0,
  `golang.org/x/crypto` 0.55.0 to 0.57.0 and `golang.org/x/mod` 0.38.0 to 0.41.0.

### Upgrade note

`thoth_tool_classification` needs a Thoth service that serves
`/:tenant-id/thoth/tool-classifications`. Against an older service, applying the
resource fails. Every other resource and data source is unchanged.

## 0.1.16 - 2026-09-18

### Added

- `thoth_governance_settings` gains an executable compliance declaration:
  `declared_regulatory_regimes` and `compliance_enforcement_mode`, with computed
  `canonical_regimes`, `compliance_coverage`, `compliance_revision` and
  `propagation_max_ms`. A declaration governs all current and future tenant
  agents, including agents with no policy record. `observe` records advisory
  findings and preserves independent authorization; `enforce` adds
  non-grantable restrictions for DENY, STEP_UP and evidence-based UNRESOLVED.
  Removing a managed declaration or setting `[]` clears it, and legacy profile
  defaults never activate the binding.
- Per-regime coverage counts are known at plan time from a catalogue pinned into
  the provider, so `terraform plan` previews which controls a declared regime
  would evaluate before any apply. These are Aten's own author classifications
  and are not a regulatory conformance assessment.
- `thoth_mcp_vendor` gains manifest signature attributes
  (`manifest_signature_status`, `_signer`, `_bundle_ref`, `_verified_at`),
  plus `capabilities`, `runtime_identity`, `egress_policy_mode` and
  `egress_allowed_host_patterns`.
- `thoth_governance_settings` gains `regulatory_regimes` for onboarding baseline
  auto-pack loading. This selects legacy packs only and does not activate
  executable compliance; the declaration fields above are separate.

### Changed

- The governance executive summary and reports overview data sources return
  additional fields.

### Security

- Updated indirect dependencies, including `golang.org/x/text` 0.37.0 to 0.41.0,
  `golang.org/x/net` 0.55.0 to 0.58.0 and `golang.org/x/crypto` 0.52.0 to 0.55.0.

### Upgrade note

Applying a compliance declaration requires a running enforcer that reports the
same catalogue and evaluator identity this provider pins **and** reports
`transactional_declarations_supported`. If it does not, the apply fails with
`Compliance capability mismatch` and changes nothing rather than writing a
declaration the service cannot honour.

A service with tenant declarations disabled will therefore refuse these fields
by design. Every other resource and data source in this release is unaffected.
Verify the three-way agreement before rollout with:

```
python3 scripts/reliability/compliance_release_preflight.py \
  --base-url https://grid.<tenant>.<apex> --tenant-id <tenant>
```

## 0.1.15 - 2026-07-23

### Fixed

- Updated provider docs for Pulumi Registry compatibility by converting
  markdown cross-links to extensionless paths and replacing bare SDK URLs with
  explicit markdown links.

## 0.1.14 - 2026-07-10

### Changed

- Release alignment patch to unblock downstream Pulumi provider `v0.1.14`
  publishing and registry metadata refresh.

## 0.1.13 - 2026-07-09

### Added

- Added policy-exception workflow resources:
  - `thoth_policy_exception`
  - `thoth_policy_exception_review`
  - `thoth_policy_change_artifact_apply`
- Added policy-exception workflow data sources:
  - `thoth_policy_exception`
  - `thoth_policy_exceptions`
  - `thoth_policy_change_artifact`
  - `thoth_policy_change_artifacts`
- Added governance + MCP summary data sources:
  - `thoth_governance_executive_summary`
  - `thoth_governance_board_incident_summary`
  - `thoth_mcp_inventory_digest`
- Added policy-exception workflow example under
  `examples/policy-exception-workflow`.

### Changed

- Expanded governance cost report coverage to include pricing-catalog metadata,
  fallback counters, and unresolved-model visibility fields.
- Refreshed provider docs/README for the new policy exception and governance
  summary surfaces.

## 0.1.12 - 2026-06-09

### Added

- Added MCP vendor registry support:
  - `thoth_mcp_vendor` resource
  - `thoth_mcp_vendors` data source
- Added MCP inventory and verification surfaces:
  - `thoth_mcp_inventory_report` data source
  - `thoth_mcp_catalog_verify` resource

### Fixed

- Stabilized `thoth_mcp_vendor.host_patterns` state behavior to avoid apply/read
  inconsistencies caused by server-side ordering differences.

## 0.1.11 - 2026-05-11

### Added

- Provider requests now include provisioning attribution metadata headers and a
  release-aware user agent so GovAPI/dashboard can identify Terraform-managed
  policy bundle updates.

## 0.1.10 - 2026-05-11

### Fixed

- Improved `thoth_evidence_backfill` endpoint compatibility for mixed GovAPI
  deployments by retrying the request against an alternate tenant-scoped path
  when the primary endpoint returns `404` or `405`.
- Added client regression tests covering evidence backfill primary-path success
  and fallback behavior on `405 Method Not Allowed`.

## 0.1.9 - 2026-05-11

### Fixed

- Fixed `thoth_policy_bundle` apply inconsistency where updates intentionally
  create a new bundle version/ID but Terraform state planning pinned `id` to
  the prior value, causing `Provider produced inconsistent result after apply`.
- Resolved `thoth_browser_policy` post-apply state errors where optional+computed
  fields could remain unknown when GovAPI omitted them from response payloads:
  - `version`
  - `created_by`
  - `updated_by`
- Added regression tests for browser policy flattening to ensure optional+computed
  fields always converge to known state values after apply.
- Updated the Trantor dev validation module's bundled OPA policies to remain
  compatible with current GovAPI parser/runtime expectations.
- Updated Trantor module provider constraint to `>= 0.1.9` so endpoint resources
  are available during module validation.

## 0.1.7 - 2026-05-10

### Added

- New endpoint inventory management resource:
  - `thoth_endpoint` for endpoint registration/update workflows
    (`endpoint_id`, `hostname`, `fleet_id`, `agent_ids`, enforcement metadata).

### Fixed

- Eliminated apply/read drift for `thoth_browser_policy` when GovAPI returns
  server-managed audit/version fields that were not set in configuration:
  - `version`
  - `created_by`
  - `updated_by`
- Eliminated sensitive state inconsistency for `thoth_mdm_provider.config_json`
  by preserving operator-provided state values even when GovAPI redacts or
  normalizes the config payload.
- Stabilized governance settings round-trip behavior in Trantor dev bootstrap
  usage by aligning model-router allowlist ordering with current GovAPI
  normalization.
- Fixed bundled Trantor OPA policy examples that previously failed parse/compile
  validation under current runtime checks.

### Changed

- Trantor module defaults now keep environment-dependent probes disabled unless
  explicitly enabled (`run_webhook_test`, MDM sync/provider, endpoint/agent key
  probes, approval decision probe) to reduce false-negative CI failures.
- GovAPI policy-bundle runtime validation path now treats Cedar enforcer-side
  validation as best-effort (GovAPI still enforces Cedar syntax/shape checks
  before write).
- Refreshed provider README, generated docs, and examples to target
  provider release `>= 0.1.7` (`~> 0.1.7` for stack components).

## 0.1.6 - 2026-05-10

### Added

- New AIRS billing report artifact data sources for invoice deliverables and export links:
  - `thoth_billing_artifacts` for recent monthly artifact listings
  - `thoth_billing_artifact` for a specific `year` + `month` artifact row
- Provider client coverage for billing artifact APIs:
  - `GET /v1/billing/artifacts`
  - `GET /v1/billing/artifacts/{year}/{month}`
- Explicit regulatory regime support in governance surfaces:
  - `regulatory_regimes` on `thoth_governance_settings`
  - `regulatory_regimes` and effective regulatory profile fields in tenant settings reads
- Updated onboarding guidance to use explicit regulatory regime declaration
  (with GovAPI fallback behavior documented).

### Changed

- Policy bundle workflows are now mode-based (`enforce` / `observe`) and no longer
  expose an environment selector on customer-facing bundle surfaces.
- Updated provider docs/README data source inventory to include billing artifact
  data sources.
- Refreshed public examples/docs/runbooks to target provider release `~> 0.1.6`.
- Renamed reserved root schema fields to satisfy Terraform provider validation:
  - `provider` -> `provider_name` on `thoth_fleet`, `thoth_fleets`,
    `thoth_browser_policies`, and `thoth_browser_enrollments`.
  - `count` -> `total_count` on `thoth_billing_artifacts`.

### Breaking Changes

- Removed `environment` from:
  - `thoth_policy_bundle` resource
  - `thoth_policy_bundles` data source
  - `thoth_effective_policy_bundles` data source

## 0.1.5 - 2026-05-10

### Added

- Billing management surface for customer-visible overage and invoice previews:
  - `thoth_billing_overage_cap` resource
  - `thoth_billing_estimate` data source
  - `thoth_billing_credit_bank` data source
- Extended billing data source outputs for reconciliation/reporting, including
  compliance receipts, low-balance alerts, FIFO credit burn details, and
  detailed line-item totals.
- Deterministic behavioral control fields on pack assignment resources:
  `mismatch_boost`, `delegation_boost`, `trust_floor`, and
  `critical_threshold`.

### Changed

- Updated provider client and docs to reflect Aten-managed pricing with
  customer-controlled overage caps and estimate workflows.
- Updated bootstrap helper scripts and provider docs for newer billing and
  deterministic-control flows.
- Updated `golang.org/x/net` dependency to `v0.53.0`.

### Compatibility

- No breaking schema removals in this release.
- Existing auth methods (`THOTH_API_KEY` and bearer token) remain supported.

## 0.1.4 - 2026-05-06

### Added

- `thoth_api_keys` data source for API key inventory queries with scope and active-state filtering.
- New scope-specific API key resources:
  `thoth_fleet_api_key`, `thoth_endpoint_api_key`, `thoth_agent_api_key`.
- New focused tenant settings resources:
  `thoth_governance_settings`, `thoth_webhook_settings`, `thoth_siem_settings`,
  and `thoth_pam_settings`.
- Fleet lifecycle coverage:
  `thoth_fleet` resource plus `thoth_fleet`, `thoth_fleets`, `thoth_endpoints`, and
  `thoth_endpoint_stats` data sources.
- Governance evidence read coverage:
  `thoth_evidence_bundle`, `thoth_evidence_chain`, and `thoth_evidence_verify`
  data sources.
- MDM and browser inventory coverage:
  `thoth_mdm_providers`, `thoth_browser_providers`, `thoth_browser_policies`, and
  `thoth_browser_enrollments` data sources.

### Removed

- Deprecated legacy API key resource `thoth_api_key`.
  Use `thoth_fleet_api_key`, `thoth_endpoint_api_key`, and `thoth_agent_api_key`.
- Deprecated legacy umbrella settings resource `thoth_tenant_settings`.
  Use `thoth_governance_settings`, `thoth_webhook_settings`,
  `thoth_siem_settings`, and `thoth_pam_settings`.

### Changed

- Provider examples and docs now target `~> 0.1.4` for next-release guidance.
- Provider registry docs include expanded authentication guidance with explicit
  org-scoped `THOTH_API_KEY` requirements and auth precedence rules.
- Updated examples, acceptance stubs, and docs to remove usage of removed resources.
- `thoth_pack_assignment` and `thoth_pack_assignment_bulk` remain separate
  lifecycle resources (no merge or schema change).
- `thoth_pack_assignment` and `thoth_pack_assignment_bulk` now expose first-class
  deterministic control fields (`mismatch_boost`, `delegation_boost`,
  `trust_floor`, `critical_threshold`) that merge into
  `overrides.behavioral_controls` / `overrides_by_pack.behavioral_controls`.
- MDM and browser provider/policy/enrollment resources remain unified multi-provider
  resources pending provider-specific typed API contracts.

### Compatibility

- This release intentionally removes deprecated resources because the provider
  is not yet in production customer use.

## 0.1.3 - 2026-05-05

### Added

- Org-level API key auth in provider configuration (`org_api_key`, `org_api_key_file`).
- `THOTH_API_KEY` environment-variable fallback for non-interactive CI/CD workflows.

### Changed

- Provider auth documentation now shows both supported methods side-by-side:
  org API key and admin bearer token.
- Examples and registry docs now prefer org API keys for automation use cases.

### Compatibility

- Existing bearer token auth remains supported
  (`admin_bearer_token`, `admin_bearer_token_file`).
- No breaking schema changes in this release.

## 0.1.2 - 2026-05-03

### Changed

- Stabilized provider packaging and release pipeline for Terraform Registry publication.
- Updated generated docs and schema snapshots for consistency across resources and data sources.

## 0.1.1 - 2026-05-02

### Added

- Signed `v0.1.1` release artifacts for Terraform Registry distribution.
- Initial complete Terraform Registry docs set for provider, resources, and data sources.

### Changed

- Updated MDM and browser resource schema fields from `provider` to `provider_name`
  to satisfy framework reserved-attribute constraints.
- Clarified release workflow examples and version validation messaging for stable and RC tags.
