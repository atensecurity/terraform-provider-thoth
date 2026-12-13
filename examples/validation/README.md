# Provider validation fixture

A configuration that uses most of the provider's resources and data sources.
CI initialises and validates it against the provider built from the same
commit, so a schema change that breaks existing configuration fails before
release. It is not a starting point for a real workspace: see `examples/basic`.

The tenant (`tenant-example`) and domain (`example.com`) are placeholders.
Environment-dependent probes (webhook test, MDM sync, policy sync, evidence
backfill, scoped keys, approval decisions) are off by default.

```bash
export THOTH_API_KEY="<org-scoped key>"
terraform init
terraform validate
```

`terraform plan` reads a live workspace, so run it only against a tenant you
can configure, with `-var tenant_id=... -var apex_domain=...`.
