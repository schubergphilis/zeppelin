## 1. Plugin change (plugins)

- [ ] 1.1 Add module-level constant `_VAR_PATTERN = re.compile(r"\$\{[^}]+\}|\{\{[^}]+\}\}|\$\([^)]+\)")` in `src/zeppelin/plugins/infrastructure.py` (plugins)
- [ ] 1.2 Extend `_validate_aws_arn` in `src/zeppelin/plugins/infrastructure.py`: after the existing partition and service checks, read `parts[4]` (account ID segment); if non-empty return `0.95` immediately; if empty, check `":".join(parts[5:])` against `_VAR_PATTERN` — return `None` if matched, `0.95` otherwise (plugins)
- [ ] 1.3 Bump `InfrastructurePlugin.version` from `"0.2.1"` to `"0.2.2"` in `src/zeppelin/plugins/infrastructure.py` (plugins)

## 2. Tests (quality)

- [ ] 2.1 Add scenarios to `TestAwsArn` in `tests/test_infrastructure_detectors.py` covering:
  - `arn:aws:s3:::${local.raw_bucket_name}` → suppressed (Terraform variable, empty account ID)
  - `arn:aws:s3:::${local.bucket}/path/${local.env}/*` → suppressed (multiple Terraform variables)
  - `arn:aws:s3:::{{bucket_name}}` → suppressed (Helm/Jinja2 variable)
  - `arn:aws:s3:::$(get_bucket)` → suppressed (shell command substitution)
  - `arn:aws:s3:::my-production-bucket` → flagged (real bucket name, no variable)
  - `arn:aws:iam::123456789012:role/${var.role}` → flagged (real account ID present)
  - `arn:aws:iam::123456789012:role/Admin` → flagged (real account ID, real resource — existing behaviour preserved) (quality)

## 3. Spec update (quality)

- [ ] 3.1 Add suppression scenarios and rationale to the `aws-arn-detection` requirement in `openspec/specs/plugins/infrastructure/spec.md` (quality)

## 4. Verify

- [ ] 4.1 Run `ruff check` and `ruff format` on `src/zeppelin/plugins/infrastructure.py` and `tests/test_infrastructure_detectors.py`
- [ ] 4.2 Run `pytest tests/test_infrastructure_detectors.py` — all tests pass
- [ ] 4.3 Run `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache` and confirm no unexpected suppressions against `../sample-datasets/docs/synthetic-sensitive-data.md`
