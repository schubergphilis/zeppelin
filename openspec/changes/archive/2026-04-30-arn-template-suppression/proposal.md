## Why

AWS ARNs that use variable references (e.g. Terraform `${local.raw_bucket_name}`, `${var.account_id}`) are flagged as INFRASTRUCTURE findings even though they expose no real infrastructure details — the ARN is a template placeholder, not a real resource identifier.

Observed in Terraform codebases with S3 ARN policies like:

```hcl
locationapi_s3replicator_resource_arns = [
  "arn:aws:s3:::${local.raw_bucket_name}",
  "arn:aws:s3:::${local.raw_bucket_name}/s3-imports/${local.locationapi_processed_bucket_name[var.environment]}/*",
]
```

These are false positives — no account ID or real bucket name is exposed.

## What Changes

The `aws-arn` detector currently validates partition and service name but does not inspect whether the ARN contains real values or variable placeholders. The rule for suppression is:

- **Variable in account ID position** (e.g. `${var.account_id}`) → already suppressed. The regex constrains the account ID segment to `\d{0,12}`, so non-digit characters prevent a match entirely. No validator change needed.
- **Digits in account ID position** → always flag. A real account ID is present regardless of what the resource portion contains.
- **Empty account ID + variable in resource** (e.g. S3 ARNs like `arn:aws:s3:::${local.bucket}`) → suppress. The ARN is a template; no real resource name is exposed. This is the gap being closed.
- **Empty account ID + real resource name** → flag. Bucket names are sensitive infrastructure detail.

Variable reference patterns to recognise in the resource portion: `${...}` (Terraform, shell), `{{...}}` (Helm, Jinja2), `$(...)` (shell command substitution).

## Capabilities

### Modified Capabilities

- `plugins/infrastructure`: `aws-arn-detection` — add suppression rule: when the account ID segment is empty and the resource portion contains a variable reference pattern, return no finding.

## Impact

- `src/zeppelin/plugins/infrastructure.py` — extend `_validate_aws_arn` to inspect account ID and resource segments; add variable pattern check
- `tests/test_infrastructure_detectors.py` — add scenarios for template ARNs (S3 with variables, IAM with variable account ID, mixed real account ID + variable resource)
- `openspec/specs/plugins/infrastructure/spec.md` — add suppression scenarios to `aws-arn-detection`
