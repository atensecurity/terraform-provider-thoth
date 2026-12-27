# Changelog

All notable changes to `terraform-provider-thoth` are documented in this file.

## 0.1.32 - 2026-12-27

Works with platform v0.6.63 or later.

### Fixed

- Creating a resource with only its required settings no longer ends in "Provider produced inconsistent result after apply".
  The record was created, and the next apply wanted to replace it. A setting you leave out now takes the value Thoth
  reports. This affected `thoth_endpoint`, `thoth_fleet`, `thoth_mcp_vendor`, `thoth_policy_bundle`, `thoth_browser_policy`,
  `thoth_browser_provider`, `thoth_browser_enrollment`, `thoth_mdm_provider`, `thoth_siem_settings`,
  `thoth_webhook_settings`, `thoth_agent_api_key`, `thoth_endpoint_api_key`, `thoth_fleet_api_key`,
  `thoth_policy_change_artifact_apply`, `thoth_evidence_backfill` and `thoth_decision_field_backfill`. If an earlier version
  left a record marked for replacement, run `terraform untaint` on it after upgrading.
- `thoth_policy_bundle`: `framework = "cedar"` or `"opa"` in lower case, `status = "paused"` and `status = "disabled"` work.
  Before, the first ended in the same error and the other two were refused.
- `thoth_policy_exception`: `requested_by` keeps the value you configure. Thoth records the identity of the credential that
  makes the request, and the difference ended in the same error.
- `thoth_browser_provider`: `config_json` keeps the value you configure, as Thoth returns its secrets masked.
- `thoth_mcp_vendor`: a new vendor without `manifest_signature_status` is registered as `pending`, where it was refused.
- `thoth_evidence_backfill`, `thoth_decision_field_backfill`, `thoth_policy_sync`, `thoth_mdm_sync` and
  `thoth_webhook_test`: changing one in place no longer fails on its `id`, which is new for every run.
- `thoth_endpoint`: the documentation says that an API key cannot add agents to an endpoint, and how a signed-in org
  admin does it.

## 0.1.31 - 2026-12-26

Upgrade with platform v0.6.63 or later, which `thoth_agent_owners` and `thoth_org_limits` need; an older platform answers
them with a not-found error.

### Added

- `thoth_agent_owners`: the people who own one agent. An owner sees the agent, may quarantine it, and never approves its held
  actions. A signed-in org admin with a recent second factor chooses them; an API key is refused. Needs the Enterprise plan.
- `thoth_org_limits`: the organisation's limits, which apply to every agent that enforces: tools no agent may call, declared
  kinds of tool no agent may call, and the largest amount a call may carry before an org admin has to approve it. A run with
  an organisation API key can add a limit or lower an amount; removing or raising one is refused when planning, and needs a
  signed-in org admin with a recent second factor. Exceptions are read-only. Setting limits needs a paid plan.
- `thoth_org_limits` data source: the limits and the exceptions to them.
- `thoth_effective_settings`: `org_limits` lists the limits as they apply to the agent, its exceptions included.
- `thoth_scoped_exceptions` data source: what approvals let agents do again without asking, with the tool, the
  arguments and when each ends. Read-only: an admin makes one while approving a held action. Needs platform v0.6.62.

### Deprecated

- `thoth_governance_settings`: `shadow_low`, `shadow_medium`, `shadow_high` and `shadow_critical` have no effect, and a
  plan now warns when one is set. Thoth uses its own built-in defaults for agents that are not registered. Removing the
  four attributes changes no decision.

## 0.1.30 - 2026-12-25

Upgrade with platform v0.6.60, which accepts `after_class` and `action_classes` in a policy rule.

### Added

- `thoth_policy`: `rules_json` can carry `after_class` (today `sensitive_data_access`), so a tool rule applies only
  after the session made an allowed call to a tool the workspace declared with that class through
  `thoth_tool_classification`. It works by the class declared for a tool. Needs platform v0.6.60.
- `thoth_policy_arming_tools` data source: which declared tools arm an `after_class` rule, and a plain message when none
  does.
- `thoth_policy`: `rules_json` can carry `action_classes`, a rule that matches every call to a tool the workspace
  declared with one of the listed classes, for example `block` for one agent on `sensitive_data_access`. It works by
  tool class, not data. Needs platform v0.6.60.

### Fixed

- `org_api_key_file` now reads the file the way `thothctl` does: the bare key, or the JSON that
  `thothctl api-keys create --organization --json` saves, whose `api_key` field (exact name) is used. Before, the provider sent
  the whole file as the key, so a plan with that JSON file failed with `net/http: invalid header field value for
  "X-Api-Key"`. A file that is empty, is JSON without an `api_key` string, or holds a value with spaces, line breaks
  or control characters now fails provider initialization with an error that names the file and never shows its
  contents.
- `admin_bearer_token_file` takes the bare token or a JSON object with a `token` string (exact name), as `thothctl`
  reads a saved sign-in. A file that is empty, starts with `{` but is not such an object, or holds spaces, line
  breaks or control characters now fails provider initialization with an error that names the file; before, the
  provider sent the file's whole text as the bearer token.

## 0.1.29 - 2026-12-13

Upgrade with platform v0.6.56, which holds for an admin a key's loosening change to data handling, the
outside-recipient guard, the compliance declaration, a fleet, an MCP vendor, the SIEM decision stream, an agent's
governance profile, a compliance pack or its overrides, a model artifact, an agent's registration, device governance
(MDM and browser providers, browser policies), the SIEM destination or the alert webhook, the tool risk overrides,
MCP control, the secret broker or the model router, and a key's apply of an exception's policy change.

### Changed

- `thoth_governance_settings`: run with an organisation API key, a change that lowers a tool's risk tier in
  `tool_risk_overrides` (a lower tier, removing an override that raised the tool, a first override below the tier its
  name gives, or a value Thoth does not know), or that loosens MCP control through `extra_settings_json` (turning it off,
  `observe_only` or `pass_through_approved` on, or approving a host no current pattern covers), is no longer applied.
  Thoth holds it for a signed-in org admin, and the apply fails with an error that names the setting and the pending
  change; nothing else in that apply is written. Taking MCP control out of enforcement was refused before; it is now
  held the same way. A change that only tightens applies at once. The resource page has the table.
- `thoth_governance_settings`: run with an organisation API key, a change that loosens the secret broker
  (`secret_broker_*`: a new or wider allowed host, any change to the auth bindings, strict endpoint mode or failing on a
  missing secret turned off, turning it on or off, another provider) or the model router (`model_router_*`: turning it
  off, a provider or model added to an allowlist or a list emptied, a failover provider that can take requests, or a
  default that sends requests somewhere they were blocked or no one chose) is held for a signed-in org admin the same
  way. Narrowing either applies at once.
- `thoth_pack_assignment`: run with an organisation API key, a compliance pack change that loosens the agent's
  policy (a higher threshold, a softer enforcement mode, fewer forced blocks or holds, a removed or softened pack rule,
  removing an override that was stricter, or a change to a policy field Thoth does not rank) is no longer applied. Thoth
  holds it for a signed-in org admin, and the apply fails with an error that names the pending change; nothing changes
  until an admin approves it. A change that only tightens applies at once, and one that changes nothing writes nothing.
  Destroying a compliance pack assignment whose rules the agent's policy still carries is held the same way. The
  resource page has the table of what counts as loosening. `thoth_pack_assignment_bulk` with a key is refused when the
  pack would loosen any target agent's policy, or when it names more than one pack.
- `thoth_pack_assignment` with a governance profile: run with an organisation API key, a change to an agent's
  governance profile, its `profile_version`, its `profile_parameters_json` or its `approval_policy_id` is no longer
  applied. Thoth holds it for that agent for a signed-in org admin, and the apply fails with an error that names the
  pending change; no state is written, so the next plan still shows it. Destroying the assignment of a profile other
  than `safe-default` with a key is held the same way and the assignment stays in state. `thoth_pack_assignment_bulk`
  with a key is refused (403) when `pack_ids` names a governance profile: use `thoth_pack_assignment` per agent.
- `thoth_agent`: run with an organisation API key, a first registration applies, but a change to an existing agent's
  `owner_email`, an `approved_scope` that adds a tool, or registering an agent Thoth discovered is held for a signed-in
  org admin. The apply fails naming the pending change and sets no state; after the approval the next plan shows no
  difference.
- `thoth_policy_change_artifact_apply`: run with an organisation API key, an apply was refused (403). It is now held
  for a signed-in org admin with a fresh second factor, who is not the person who requested the exception: the apply
  fails with an error that names the pending change, nothing is in force and the exception's temporary override stays.
  After the admin approves it, the next apply completes without applying it again.
- `thoth_mdm_provider` and `thoth_browser_provider`: run with an organisation API key, turning a provider off is no
  longer applied. Thoth holds it for a signed-in org admin, and the apply fails with an error that names the pending
  change; `terraform destroy` (which turns it off) warns instead and stops managing it. Run with an API key, any change
  to `config_json` is refused with 403, plain secrets included: rotate credentials as a signed-in admin.
- `thoth_browser_policy`: run with an organisation API key, every create, change or activation of a policy waits for
  a signed-in org admin (every save changes the version, which decides the policy browsers apply), and the apply fails
  naming the pending change. A key's `version` is ignored.
- `thoth_data_handling`: run with an organisation API key, a change that loosens anything (keeps more of tool
  arguments or prompts, relies on a client's local scan or on more scanner rulesets, or stops requiring a scan) is no
  longer applied. Thoth holds it as a pending change for a signed-in org admin, and the apply fails with an error that
  names the pending change and how to approve it. Nothing changes until an admin approves it; running apply again
  returns the same pending change, and after the approval the next plan shows no difference. A change that only
  tightens applies at once, as before. `terraform destroy` warns instead of failing when its restore is held. The
  resource page has the table of what counts as loosening.
- `thoth_recipient_policy`: run with an organisation API key, a change that loosens the outside-recipient guard (a mode
  toward `off`, a new internal or allowed external domain, a new allowed destination, or switching between listed
  internal domains and the sign-in domains) is no longer applied. Thoth holds it for a signed-in org admin, and the
  apply fails with an error that names the pending change, as `thoth_data_handling` does. A change that only tightens
  applies at once. `terraform destroy` warns instead of failing when its restore is held. The resource page has the
  table of what counts as loosening.
- `thoth_governance_settings`: run with an organisation API key, a change that loosens the compliance declaration
  (removing a declared regime, clearing the declaration, or moving it from `enforce` to `observe`) is no longer
  applied. Thoth holds it for a signed-in org admin, and the apply fails with an error that names the pending change;
  nothing else in that apply is written. A first declaration, an added regime or `observe` to `enforce` applies at
  once. `terraform destroy` of a managed declaration warns instead of failing when its clear is held.
- `thoth_fleet`: run with an organisation API key, a change that loosens a fleet (a status toward `paused` or `error`,
  a lower `rollout_pct`, `staged` to `canary`, the provider turned off or replaced, the policy removed or replaced, or
  destroying a fleet that has endpoints or a rollout) is no longer applied. Thoth holds it for a signed-in org admin,
  and the apply or destroy fails with an error that names the pending change. A held destroy keeps the fleet in state.
  A change that only tightens, or only renames, applies at once. The resource page has the table.
- `thoth_mcp_vendor`: run with an organisation API key, a change that loosens the MCP vendor registry (registering a
  vendor, approving one, adding host patterns, egress hosts or capabilities, recording or changing a verified manifest
  signature, changing the runtime identity, egress mode `enforce` to `observe`, removing a vendor that is not approved,
  or withdrawing the last approved vendor) is no longer applied. Thoth holds it for a signed-in org admin, and the
  apply fails with an error that names the pending change, as `thoth_data_handling` does; no state is recorded for a
  held create. A change that only tightens applies at once. A held `terraform destroy` warns: Terraform stops managing
  the vendor and it stays registered until an admin approves the removal. The resource page has the table of what
  counts as loosening.
- `thoth_siem_decision_stream`: run with an organisation API key, a change that sends the SIEM less (turning the stream
  off, `all` to `non_allow`, or a lower `allow_sample_rate`) is no longer applied. Thoth holds it for a signed-in org
  admin and the apply fails naming the pending change. A change that only sends more applies at once. `terraform
  destroy` with a key on a running stream warns instead of turning it off: the stream keeps running until an admin
  approves.
- `thoth_model_artifact`: run with an organisation API key, a step that loosens an artifact's checks (registering with
  no `digest_sha256`, the `sovereign` profile or a signing status that claims a check; a `passed` screening; a
  provenance result of `verified` that is not Thoth's own cryptographic check; activating on a waiver, a manual
  attestation or with no digest) is no longer applied. Thoth holds it for a signed-in org admin, and the apply fails
  with an error that names the pending change. A held registration sets no state. `waiver_reason` with a key now fails
  with `key_loosening_needs_person`: a waiver is a person's decision. The resource page has the table.
- `thoth_siem_settings` and `thoth_webhook_settings`: run with an organisation API key, a change that turns delivery
  off, points it at another URL (or a first URL), changes the SIEM provider, or clears the signing secret is no longer
  applied. Thoth holds it for a signed-in org admin, and the apply fails with an error that names the pending change;
  nothing else in that apply is written. Turning delivery on where it already points, or rotating the secret on its
  own, applies at once. A held change never stores a secret, so an apply that sets a new secret together with such a
  change is refused: apply the secret on its own first. The resource pages describe it.
- `thoth_data_handling`: `require_client_findings` no longer defaults to `false`. Left out of the configuration, the
  workspace's current value is kept (new trial workspaces start with `true`), and `terraform destroy` no
  longer turns it off. Set it explicitly to manage it.

## 0.1.28 - 2026-12-12

Upgrade with platform v0.6.54. The provider changes how it destroys one resource and adds one setting; the other notes
describe what that platform release does, so an apply that switched an agent with no approved scope to `enforce` now
fails.

### Added

- `thoth_org_security_settings`: `held_action_slack_approval` shows whether approving held actions from Slack is on
  for a customer-hosted deployment, and Terraform can set `require_fresh_sign_in` to turn it off. Turning it on
  (`allow`) is a signed-in org admin's decision with a fresh sign-in; Thoth refuses it from an API key, so Terraform
  cannot turn it on. Left out, the current value is kept.

### Changed

- `thoth_agent` and `thoth_agent_enforcement`: the descriptions now say what an approved scope does. It lets the
  agent's calls pass Thoth's identity check, so the agent can be switched to `enforce`; it does not let a tool run
  without a hold. To let specific tools run without a hold, an org admin approves a policy rule that grants them
  (`thoth_policy` `allowed_tools`). Nothing else changes.

- `thoth_browser_policy`: a policy in `monitor` (the default) no longer blocks anything. Thoth now compiles it to an
  empty policy, so `compiled_policy_json` is `{}`, and `thothctl browser sync` prints the extensions it would block,
  writes nothing to the browser and removes a policy file it wrote while the policy enforced. Set
  `enforcement_mode = "enforce"` for the policy to be applied. The attribute descriptions say so.

- `thoth_agent_enforcement`: Thoth now refuses `enforce` for an agent with no approved scope, because every one of its
  calls would be refused. The apply fails with `agent_scope_required_for_enforce` and says what to set: give the agent
  an `approved_scope` on its `thoth_agent`, or a `thoth_policy` that grants `allowed_tools`, then apply again.
  Destroying the resource for such an agent no longer fails: the agent keeps its current mode and the provider warns.
- `thoth_agent`: a new agent that Thoth has never governed (no policy, endpoint, discovered record or decided call,
  whether or not decision capture is on),
  created without a `thoth_agent_enforcement`, now starts in `observe` (Thoth records what enforcing would decide and
  allows every action), or in `enforce` when the workspace's organisation floor requires it. It used to run its default
  policy, which enforces, so an agent with no approved scope had every call refused. Any other agent, including one
  with a `thoth_policy` created first, keeps its policy and mode. Add a `thoth_agent_enforcement` to choose the mode.

## 0.1.27 - 2026-12-11

Upgrade before or with platform v0.6.53. The provider changes how it reads one resource; the other notes describe what
that platform release refuses from an API key, so a plan that loosened these settings with a key now fails at apply.

### Changed

- **`thoth_policy`: a change to an active rule no longer takes it out of enforcement.** With platform v0.6.53, an API
  key's change to an active rule waits beside it as a pending replacement, and the active rule keeps enforcing its
  current content until a signed-in org admin approves the change. The provider reads such a rule with the new content
  and `status = "pending"`, so the apply and the next plan show no difference. Upgrade the provider before or with
  that platform release.
- **`thoth_endpoint` with an API key: a looser value is refused, never dropped (platform v0.6.53).** A new endpoint
  starts in `enforce`; `enforcement_mode` may only tighten, `status` may only be `online` or `offline` (a quarantine
  is set and lifted elsewhere), and `agent_ids` may only keep or remove agents. A looser value fails the apply with 403
  `key_loosening_needs_person`; a signed-in org admin with a recent second factor (`use_thothctl_session`) makes that
  change.
- **`thoth_agent_enforcement`: `after_decline` may only get stricter with an API key (platform v0.6.53).**
  `raise` < `stop` < `quarantine`, and a shorter `after_decline_minutes` is softer.

### Added

- **`thoth_fleet_api_key` can create a fleet enrolment key (platform v0.6.53).** Set `permissions = ["enroll"]`, with
  no other permission. The key only lets a machine in that fleet add itself to your endpoint inventory, together with
  its agent key, with `thoth hook enrol` in `thoth` 0.4.5 on a dedicated or customer-hosted deployment.

## 0.1.26 - 2026-12-09

Requires platform: v0.6.50

The new resources and data sources need platform v0.6.50 or later. Upgrading from 0.1.25 changes no
existing resource or data source, so `terraform plan` after the upgrade shows no difference.

### Changed

- **Creating keys with an API key needs the `key_issuer` permission (platform v0.6.50).** A provider
  run authenticated with an API key now needs that key to hold `key_issuer` to create keys with
  `thoth_agent_api_key`, `thoth_fleet_api_key` and `thoth_endpoint_api_key`. A signed-in
  administrator (`use_thothctl_session`) is not affected. Keys already in state are untouched. To
  keep automation working, have a signed-in org admin create an issuer key:
  `thothctl api-keys create --organization --permission write --permission key_issuer`.

### Added

- `thoth_agent_baseline_settings` sets what a deviation from an agent's accepted behavioural
  baseline does. Accepting and declining a baseline stay a person's steps.
- `thoth_agent_baseline` data source reads an agent's baseline, read-only.
- `thoth_tool_class_recommendations` and `thoth_proposals` data sources read Thoth's advisory
  tool-class recommendations, read-only. Confirming a class is a person's step.
- `thoth_org_floor` resource and data source manage and read the organisation enforcement floor. A
  run authenticated by an API key can only tighten it; lowering or removing it needs a signed-in org
  admin with a recent second factor.
- `thoth_effective_settings` data source reads what the layered controls resolve to for one
  registered agent, and which layer decided it.

## 0.1.25 - 2026-11-28

Needs platform v0.6.39 or later.

### Changed

- `thoth_policy`: every write through an API key waits for a person. A new rule starts `pending`,
  and Thoth does not enforce it until a signed-in org admin decides it. The provider warns for a
  `pending` or `rejected` rule; read `status`.
- `thoth_policy_bundle`: a create, update or destroy made with an API key is held pending until a
  signed-in org admin approves it. The provider stops with a "pending approval" error.
- `thoth_policy_exception_review` and `thoth_policy_change_artifact_apply` are refused for an API
  key: a review or apply is a signed-in person's decision.

### Added

- `thoth_endpoint_api_key`: `kind`, `allowed_agents` and `allowed_tools` issue the runtime key of the
  customer-hosted MCP gateway.
- `thoth_tool_inventory` data source: the workspace's tools with Thoth's advisory recommendation for
  each. Read-only.
- `thoth_policy` gains `argument_conditions`: numeric checks on a tool's arguments, for example hold
  `approve_expense` when `amount` is over a value you set.
- `thoth_tenant_approvers` resource: who may approve held actions on a workspace with no Slack
  workspace connected. Needs a signed-in admin session, not an API key.
- `thoth_data_handling` gains `locked`, a one-way lock for a workspace that handles protected health
  information, and `accept_local_scan`, `accepted_scanner_ruleset_hashes` and
  `require_client_findings` for a client's own scan.
- `thoth_governance_settings`: a `secret_broker_auth_bindings_json` binding may set `upstream`,
  `agent_ids` and `tools`.

### Fixed

- `thoth_agent` no longer fails after apply with "Provider produced inconsistent result" for
  `display_name`, `owner_email` and `approved_scope`.

## 0.1.24 - 2026-11-05

Needs platform v0.6.32 or later (evidence packs need v0.6.18 or later, and `after_decline` needs
v0.6.29 or later).

### Added

- `thoth_recipient_policy` resource: the outside-recipient guard, with `mode` `observe`, `enforce`
  or `off`.
- `thoth_evidence_pack` resource and `thoth_evidence_packs` data source: build a signed evidence
  pack for a period and list the workspace's packs.
- `thoth_agent_observe_summary` data source: what enforcing would have held or denied for an agent
  in observe mode, and whether it is ready to enforce.
- `thoth_agent_enforcement` gains `after_decline` and `after_decline_minutes`: what a person
  declining one of the agent's held actions does.

### Changed

- Registering an agent (`thoth_agent`) needs an admin on every workspace, from platform v0.6.31.

### Security

- Updated `golang.org/x/net`, a security update.

## 0.1.23 - 2026-10-28

Needs platform v0.6.13 or later for `thoth_policy`, `thoth_team_member`, `thoth_slack_approvals`,
`thoth_model_artifact` and `thoth_org_security_settings`.

### Added

- `thoth_policy` resource: a policy rule in dev or prod.
- `thoth_team_member` and `thoth_slack_approvals` resources: team members, the Slack approvals
  channel and its reviewers. Both need a signed-in admin (`use_thothctl_session`).
- `use_thothctl_session` (and `thothctl_session_file`): the provider acts as the person signed in
  with `thothctl auth login`. CI/CD keeps using API keys.
- `thoth_model_artifact` resource and `thoth_model_artifacts` data source: the model artifact
  registry and its activation gate.
- `thoth_org_security_settings` resource: require a second factor, limit how long a sign-in lasts,
  and restrict the networks people and API keys may connect from.
- `thoth_agent` resource: registers an agent with its display name, owner and approved scope.

### Changed

- `thoth_policy_change_artifact_apply`: the same policy is never applied twice, and applying needs a
  plan with policy bundles.
- `thoth_policy_exception.hold_token` is sensitive and write-only.

## 0.1.22 - 2026-10-24

### Added

- `thoth_siem_decision_stream` resource: which enforcement decisions are sent to the workspace's
  SIEM destination.
- `thoth_tool_classification` gains optional `target_sensitivity` and `acting_privilege`, sent with
  each decision in the SIEM decision stream.
- `thoth_agent_enforcement` resource: an agent's mode, `observe` or `enforce`.

## 0.1.21 - 2026-10-24

### Added

- `thoth_data_handling` resource: what Thoth keeps of your agents' tool arguments, prompts, model
  output and tool results. The defaults are hashed arguments and dropped prompts.
- `thoth_decisions` data source: recorded enforcement decisions, newest first, with filters.

## 0.1.20 - 2026-10-23

### Fixed

- A trial or self-serve workspace now reaches `https://api.atensecurity.com` when `api_base_url` is
  omitted. Dedicated tenants are unchanged.

## 0.1.19 - 2026-10-19

### Added

- `thoth_tool_classification` accepts an optional `agent_id` to scope a tool declaration to one
  agent.

### Fixed

- Webhook, SIEM and PAM resources preserve the configured secret in Terraform state when the service
  returns a redacted value, preventing permanent drift.

## 0.1.18 - 2026-10-18

### Added

- `thoth_pack_assignment` accepts the governance profiles `safe-default`, `coding-agent`,
  `finance-operations` and `customer-support` as `pack_id`.
- `profile_version` pins the profile version.
- `profile_parameters_json` sets the paid-plan profile parameters.

### Upgrade note

Profiles need a Thoth service with agent profiles. Trial tenants can choose one profile and cannot set
parameters. Removing a profile assignment returns the agent to `safe-default`.

## 0.1.17 - 2026-10-16

### Added

- `thoth_tool_classification` declares the reviewed effects of one exact tool name (`read`, `write`,
  `delete`, `execute`, `export`, `external_call`, `bulk_operation`, `credential_access`,
  `sensitive_data_access`). Wildcards are refused.

### Security

- Updated indirect dependencies, including `golang.org/x/net`, `golang.org/x/crypto` and
  `golang.org/x/mod`.

### Upgrade note

`thoth_tool_classification` needs a Thoth service that supports tool classifications. Every other
resource and data source is unchanged.

## 0.1.16 - 2026-09-18

### Added

- `thoth_governance_settings` gains an executable compliance declaration:
  `declared_regulatory_regimes` and `compliance_enforcement_mode`. `observe` records advisory
  findings; `enforce` adds restrictions.
- `terraform plan` previews which controls a declared regime would evaluate. These are Aten's own
  classifications and are not a regulatory conformance assessment.
- `thoth_mcp_vendor` gains manifest signature attributes, `capabilities`, `runtime_identity`,
  `egress_policy_mode` and `egress_allowed_host_patterns`.
- `thoth_governance_settings` gains `regulatory_regimes` for onboarding baseline pack loading.

### Changed

- The governance executive summary and reports overview data sources return additional fields.

### Security

- Updated indirect dependencies, including `golang.org/x/text`, `golang.org/x/net` and
  `golang.org/x/crypto`.

### Upgrade note

Applying a compliance declaration requires a Thoth service that supports it. If it does not, the apply
fails with `Compliance capability mismatch` and changes nothing. Every other resource and data source
in this release is unaffected.

## 0.1.15 - 2026-07-23

Maintenance release. Provider documentation links were updated.

## 0.1.14 - 2026-07-10

Maintenance release.

## 0.1.13 - 2026-07-09

### Added

- Policy-exception workflow resources: `thoth_policy_exception`, `thoth_policy_exception_review`
  and `thoth_policy_change_artifact_apply`.
- Policy-exception workflow data sources: `thoth_policy_exception`, `thoth_policy_exceptions`,
  `thoth_policy_change_artifact` and `thoth_policy_change_artifacts`.
- Governance and MCP summary data sources: `thoth_governance_executive_summary`,
  `thoth_governance_board_incident_summary` and `thoth_mcp_inventory_digest`.

### Changed

- The governance cost report returns additional fields.

## 0.1.12 - 2026-06-09

### Added

- MCP vendor registry support: `thoth_mcp_vendor` resource and `thoth_mcp_vendors` data source.
- MCP inventory and verification: `thoth_mcp_inventory_report` data source and
  `thoth_mcp_catalog_verify` resource.

### Fixed

- Stabilized `thoth_mcp_vendor.host_patterns` state behavior.

## 0.1.11 - 2026-05-11

### Added

- Provider requests now identify themselves, so Terraform-managed policy bundle updates are
  recognisable in Thoth.

## 0.1.10 - 2026-05-11

### Fixed

- Improved `thoth_evidence_backfill` compatibility across Thoth service versions.

## 0.1.9 - 2026-05-11

### Fixed

- Fixed `thoth_policy_bundle` updates failing with an inconsistent-result error after apply.
- Resolved `thoth_browser_policy` post-apply state errors for `version`, `created_by` and
  `updated_by`.

## 0.1.7 - 2026-05-10

### Added

- `thoth_endpoint` resource for endpoint registration and update.

### Fixed

- Eliminated apply/read drift for `thoth_browser_policy`.
- Eliminated sensitive state inconsistency for `thoth_mdm_provider.config_json`.

## 0.1.6 - 2026-05-10

### Added

- Billing report artifact data sources: `thoth_billing_artifacts` and `thoth_billing_artifact`.
- `regulatory_regimes` on `thoth_governance_settings`.

### Changed

- Policy bundle workflows are now mode-based (`enforce` / `observe`).
- Renamed reserved schema fields: `provider` to `provider_name` on `thoth_fleet`, `thoth_fleets`,
  `thoth_browser_policies` and `thoth_browser_enrollments`, and `count` to `total_count` on
  `thoth_billing_artifacts`.

### Breaking Changes

- Removed `environment` from the `thoth_policy_bundle` resource and the `thoth_policy_bundles` and
  `thoth_effective_policy_bundles` data sources.

## 0.1.5 - 2026-05-10

### Added

- Billing management: `thoth_billing_overage_cap` resource, and `thoth_billing_estimate` and
  `thoth_billing_credit_bank` data sources.
- Behavioural control fields on pack assignment resources.

### Compatibility

- No breaking schema removals in this release.

## 0.1.4 - 2026-05-06

### Added

- `thoth_api_keys` data source, and scope-specific API key resources `thoth_fleet_api_key`,
  `thoth_endpoint_api_key` and `thoth_agent_api_key`.
- Focused settings resources: `thoth_governance_settings`, `thoth_webhook_settings`,
  `thoth_siem_settings` and `thoth_pam_settings`.
- `thoth_fleet` resource, with `thoth_fleet`, `thoth_fleets`, `thoth_endpoints` and
  `thoth_endpoint_stats` data sources.
- Evidence data sources: `thoth_evidence_bundle`, `thoth_evidence_chain` and
  `thoth_evidence_verify`.
- MDM and browser data sources: `thoth_mdm_providers`, `thoth_browser_providers`,
  `thoth_browser_policies` and `thoth_browser_enrollments`.

### Removed

- `thoth_api_key`. Use `thoth_fleet_api_key`, `thoth_endpoint_api_key` and `thoth_agent_api_key`.
- `thoth_tenant_settings`. Use `thoth_governance_settings`, `thoth_webhook_settings`,
  `thoth_siem_settings` and `thoth_pam_settings`.

## 0.1.3 - 2026-05-05

### Added

- Org-level API key auth in provider configuration (`org_api_key`, `org_api_key_file`), with a
  `THOTH_API_KEY` environment-variable fallback for CI/CD.

### Compatibility

- Existing bearer token auth remains supported. No breaking schema changes in this release.

## 0.1.2 - 2026-05-03

Maintenance release.

## 0.1.1 - 2026-05-02

### Added

- Signed release artifacts for Terraform Registry distribution, with Registry docs for the provider,
  resources and data sources.

### Changed

- MDM and browser resource schema fields renamed from `provider` to `provider_name`.
