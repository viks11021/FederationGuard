# FederationGuard v0.1 implementation guide

## Data flow

The CLI validates a local [inventory](schemas/inventory.json). Optional adapters
replace the selected side of the inventory. The engine evaluates paths and
returns a [report](schemas/report.json). Renderers have no credential access.
Use `federationguard schema scope` to inspect the [scope](schemas/scope.json).

Each pipeline lists the accounts it is expected to reach. Connection permissions
are independent observations. A null list means missing evidence. An empty
list means no listed grants. The inventory supports one pool and one OIDC
provider per scan. Input files and responses are capped at 4 MB each.
The product of pipeline, connection and account counts cannot exceed 10,000.

The graph has one route per pipeline, connection and account combination.
The three edges are authorization, provider federation and direct IAM binding.
A denied edge blocks a route. Otherwise an unknown edge makes it unknown.
Any allowed route establishes modeled access. All routes must be denied to
establish modeled denial. Each entity type receives numbers in sorted alias
order. Keep the input private to map numbers back to aliases.

## Rule assumptions

| Rule | Interpretation |
| --- | --- |
| FG-001 | Recognize the legacy vstoken.dev.azure.com issuer and the Microsoft login v2.0 issuer family. Other families are unknown. |
| FG-002 | Check enabled state, exact issuer, explicit audience membership and direct assertion.sub mapping. Unsupported mappings, implicit audiences and unevaluated conditions introduce uncertainty. |
| FG-003 | Compare each modeled path with the expected account list. Flag unexpected access and missing expected access. |
| FG-004 | Flag an explicit all-pipelines grant. Missing broad permission data is unknown. |
| FG-005 | Estimate redesign need from legacy issuer or provider incompatibility. Compatibility requires a recognized modern issuer and matching evidence. This is a migration heuristic. |

These checks assume the input describes the intended provider and issued claims.
They do not validate tokens, evaluate CEL, model inherited roles, deny policies,
custom roles, group expansion or chained impersonation. Direct grants cover
roles/iam.workloadIdentityUser for exact subjects and pool-wide principals.
Unresolved bindings can make a negative result unknown.

## Optional inputs

Start with a private inventory containing your own aliases and expectations.
Use empty objects for connections or accounts that will be collected.
Never mix demonstration data with live observations. A scope can contain
either or both sections. Every selected side must cover all its aliases.

```json
{
  "azure": {
    "organization": "example",
    "project": "demo",
    "endpoints": {"alpha": "example-endpoint-id"},
    "pipeline_ids": {"build-a": 1}
  },
  "google": {
    "number": "123456789012",
    "pool": "demo",
    "provider": "example",
    "accounts": {"deploy-a": "demo@example.iam.gserviceaccount.com"}
  }
}
```

For read-only metadata, use `federationguard scan inventory/input.json --live scope.json`.
Supply short-lived bearer tokens via FG_AZURE_TOKEN and FG_GOOGLE_TOKEN only
for selected services. The adapter reads the named resources only. If an
endpoint omits the token audience, compatibility can remain unknown.

For offline configuration review use
`federationguard scan inventory/input.json --terraform scope.json config.tf.json`.
Provide the Google section and a literal Terraform JSON resource object.
The adapter selects google_iam_workload_identity_pool_provider by project
number, pool and provider ID. Use an oidc block array. It reads
google_service_account_iam_member and google_service_account_iam_binding
with service_account_id in projects/NUMBER/serviceAccounts/EMAIL form.
A single file is partial evidence, so missing grants stay unknown. Native
HCL, expressions, modules, state files and plan execution are outside scope.

## Next validation

Compare results against approved test tenants before relying on live inputs.
Priorities are claim variations, conditional mappings and multi-provider
inventories. Report discrepancies using synthetic reproductions only.
