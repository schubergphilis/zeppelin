## Context

The `aws-arn` detector in `infrastructure.py` matches ARNs using `_PAT_AWS_ARN` and validates them via `_validate_aws_arn`. The regex constrains the account ID segment to `\d{0,12}` (zero to twelve digits), which means variable references like `${var}` never match in the account ID position. However, the account ID segment may legally be empty — S3 ARNs and other global resources use `arn:aws:s3:::bucket-name` with no region or account ID. When the resource portion of such an ARN is itself a variable reference (e.g. Terraform interpolation), the ARN contains no real infrastructure detail, but the detector still flags it at 0.95 confidence.

Both bucket names and account IDs are considered sensitive (INFRASTRUCTURE). The suppression target is ARNs that expose neither a real account ID nor a globally unique resource identifier.

S3 is the only AWS service where resources (bucket names) are **globally unique** across all AWS accounts. For all other services, a resource name without an account ID is not uniquely identifying — `arn:aws:states:::aws-sdk:glue:startWorkflowRun` reveals that Step Functions calls Glue, but not which organisation owns it. This is not sensitive. Only S3 ARNs with real bucket names warrant a finding when the account ID is absent.

## Goals / Non-Goals

**Goals:**
- Suppress `aws-arn` findings when the ARN is a template: empty account ID segment and variable reference(s) in the resource portion.
- Suppress `aws-arn` findings when the account ID is empty and the service is not `s3` — non-S3 resources are not globally unique without an account ID.
- Preserve findings when the ARN contains a real (non-empty) account ID, even if the resource portion is a variable.
- Preserve findings when the ARN has an empty account ID, service is `s3`, and the bucket name is real (not a variable).
- Cover common variable syntaxes: `${...}` (Terraform, shell), `{{...}}` (Helm, Jinja2), `$(...)` (shell command substitution).

**Non-Goals:**
- Changing the `aws-account-id` detector (standalone 12-digit numbers). That detector is unaffected.
- Suppressing ARNs with partially-variable resource names mixed with real account IDs.
- Detecting or validating specific AWS service resource formats beyond the service name check.

## Decision: Extend `_validate_aws_arn` to inspect account ID, service, and resource segments

The validator already receives the full matched ARN string and splits it on `:`. Add checks after the existing partition and service validation:

1. If the account ID segment (`parts[4]`) is non-empty, the ARN contains a real account ID — return `0.95` immediately (current behaviour, no change).
2. If the account ID segment is empty and the service is not `s3` — return `None`. Non-S3 resources are account-scoped; without an account ID they are not globally identifying.
3. If the account ID segment is empty and the service is `s3`, check the resource portion for variable reference patterns. If a pattern matches, return `None` (template). Otherwise return `0.95` (real bucket name — globally unique, flag it).

**Variable pattern:**

```python
_VAR_PATTERN = re.compile(r"\$\{[^}]+\}|\{\{[^}]+\}\}|\$\([^)]+\)")
```

This covers:
- `${local.raw_bucket_name}` — Terraform / shell parameter expansion
- `{{bucket_name}}` — Helm / Jinja2
- `$(aws sts get-caller-identity)` — shell command substitution

**Resulting logic in `_validate_aws_arn`:**

```python
account_id = parts[4]
if account_id:
    return 0.95  # real account ID present — always flag

service = parts[2]
if service != "s3":
    return None  # non-S3 resources are account-scoped; not globally unique without account ID

resource = ":".join(parts[5:])
if _VAR_PATTERN.search(resource):
    return None  # template ARN — no real bucket name exposed

return 0.95  # real S3 bucket name — globally unique, flag it
```

**Why this placement:** `_validate_aws_arn` is already the right extension point — it is the sole gatekeeper for the `aws-arn` rule and receives the full matched string.

**Why not extend the regex:** The regex is intentionally narrow on the account ID (`\d{0,12}`). Widening it to capture variable syntax in that position would require significant restructuring and risk false matches elsewhere. The validator is the cleaner seam.

**Confidence rationale (unchanged):** 0.95 is justified by the structural specificity of the full `arn:partition:service:region:account:resource` format with valid partition and service name. Suppression (return `None`) applies only when the ARN demonstrably contains no real values — confidence scoring is moot for a template.

## Architecture

The diff touches three locations:

- `src/zeppelin/plugins/infrastructure.py`:
  - Add `_VAR_PATTERN` module-level constant.
  - Extend `_validate_aws_arn` with account ID and resource checks (~6 lines).
  - Remove the trailing `\b` anchor from `_PAT_AWS_ARN` (see below).
  - Strip trailing non-word characters from the stored `Finding.match` in `_run_detector` (see below).
  - Bump `version` from `"0.2.1"` to `"0.2.3"` (patch: detection logic and match format both changed).

- `tests/test_infrastructure_detectors.py`:
  - Add scenarios to `TestAwsArn` covering all suppression and non-suppression cases.
  - Add assertion that `Finding.match` excludes surrounding punctuation.

- `openspec/specs/plugins/infrastructure/spec.md`:
  - Add suppression scenarios and rationale to `aws-arn-detection`.

**Why the `\b` anchor was removed from `_PAT_AWS_ARN`:** The original regex `...\S+)\b` used a trailing word-boundary to prevent the regex engine from capturing surrounding quote or punctuation characters. This works for simple trailing quotes, but it also prevents capturing the closing `}` of `${local.bucket}` or the `)` of `$(get_bucket)`, because `}` and `)` are non-word characters that cause `\b` to backtrack before them. Without the full closing delimiter, `_VAR_PATTERN` cannot match the template syntax and the ARN would be incorrectly flagged.

Removing the `\b` allows `\S+` to capture the full resource segment including any closing delimiters, so `_VAR_PATTERN` can match template syntax reliably.

**Match normalisation in `_run_detector`:** Removing `\b` means `\S+` now captures trailing punctuation from surrounding syntax (closing quotes, backticks, etc.) that should not appear in the user-visible `Finding.match` field. A post-validation strip — `re.sub(r"\W+$", "", matched)` — trims trailing non-word characters before the `Finding` is constructed. This is equivalent to what the old `\b` anchor produced, restoring stable match strings for allow-list entries.

## Test Scenarios

| ARN | Expected | Reason |
|---|---|---|
| `arn:aws:s3:::${local.raw_bucket_name}` | suppressed | S3, empty account ID, Terraform variable |
| `arn:aws:s3:::${bucket}/path/${env}/*` | suppressed | S3, empty account ID, multiple Terraform variables |
| `arn:aws:s3:::{{bucket_name}}` | suppressed | S3, empty account ID, Jinja2/Helm variable |
| `arn:aws:s3:::$(get_bucket)` | suppressed | S3, empty account ID, shell command substitution |
| `arn:aws:s3:::my-production-bucket` | flagged | S3, real bucket name, globally unique |
| `arn:aws:iam::${var.account_id}:role/Deploy` | suppressed | variable in account ID position (regex already prevents match) |
| `arn:aws:iam::123456789012:role/${var.role}` | flagged | real account ID present |
| `arn:aws:iam::123456789012:role/Admin` | flagged | real account ID, real resource |
| `arn:aws:states:::aws-sdk:glue:startWorkflowRun` | suppressed | non-S3, empty account ID, not globally unique |
| `arn:aws:lambda:eu-west-1::function:my-func` | suppressed | non-S3, empty account ID, not globally unique |

## Risks / Trade-offs

**Variable pattern in resource, account ID partially populated.** If someone writes `arn:aws:iam::123:role/${var.role}` (partial account ID, fewer than 12 digits), the account ID segment is non-empty so the ARN is flagged. This is correct — a partial account ID is still a real value leaking infrastructure detail.

**False negatives from unknown variable syntaxes.** The pattern covers three common families. A custom templating engine with a different syntax (e.g. `%{var}`, `<var>`) would not be suppressed. Acceptable — these are uncommon in IaC codebases, and a false positive on a genuinely template ARN is preferable to missing real account IDs. Users can add allow-list entries for persistent false positives.

**Partial-real-prefix false negative.** `arn:aws:s3:::company-prod-${var.env}` is suppressed because `_VAR_PATTERN` matches `${var.env}`, but the `company-prod-` prefix is a literal organisational naming convention that reveals real infrastructure context. The detector cannot distinguish a meaningful prefix from a generic one without organisational knowledge, so the current rule suppresses the whole ARN on any variable match. Users with naming conventions that embed sensitive context in the literal prefix should add an allow-list entry for the bucket prefix pattern, or scan for the prefix string separately. This tradeoff is accepted: suppressing a template ARN whose account ID is also absent is safer than flagging every deployment-specific ARN that references a variable environment name.

**Version bump (0.2.1 → 0.2.3).** Two distinct changes warrant a version bump: detection logic (suppression of non-S3 and template ARNs) and match format (trailing non-word chars stripped). Stale cache entries from 0.2.1 or 0.2.2 would have incorrect match values — the bump to 0.2.3 ensures a clean rescan.
