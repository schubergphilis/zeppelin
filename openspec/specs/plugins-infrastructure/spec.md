# Plugins: Infrastructure

## Purpose

Detects sensitive infrastructure details in scanned files: private and public IP addresses, CIDR ranges, AWS ARNs, AWS account IDs, cloud resource IDs, internal hostnames, environment-specific URLs, and organization-specific internal domain patterns. All findings are classified as category INFRASTRUCTURE. Validators suppress documentation ranges, loopback addresses, well-known public services, and common false positive patterns (timestamps, version strings, Java imports, Dockerfiles, package names) to keep noise low without missing real infrastructure exposure.

## Requirements

### Requirement: private-ip-detection

The system SHALL detect any valid IPv4 address in an RFC 1918 private range with confidence 0.95.

The system SHALL NOT detect loopback addresses (127.0.0.0/8).

The system SHALL NOT detect link-local addresses (169.254.0.0/16).

The system SHALL NOT detect RFC 5737 documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or IETF Protocol Assignments (192.0.0.0/24).

The system SHALL NOT detect broadcast (255.255.255.255) or zero (0.0.0.0) addresses.

The system SHALL NOT detect public IP addresses (non-RFC 1918 routable IPs).

The system SHALL suppress common default IPs (10.0.0.0, 10.0.0.1, 192.168.0.0, 192.168.0.1, 192.168.1.1) when `flag_common_defaults` is false (the default).

The system SHALL detect common default IPs when `flag_common_defaults` is true.

The system SHALL NOT detect addresses with invalid octets (e.g., 10.256.1.1).

Detects RFC 1918 private IP addresses (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) using a dotted-quad regex with post-match validation against `ipaddress` to confirm RFC 1918 membership. Suppresses loopback, link-local, broadcast, zero-address, and RFC 5737 documentation ranges via the shared `is_excluded_ip` check. Suppresses common default/placeholder IPs (10.0.0.0, 10.0.0.1, 192.168.0.0, 192.168.0.1, 192.168.1.1) by default; this suppression is configurable via `flag_common_defaults`.

#### Scenario: RFC 1918 10.x address detected

- GIVEN text containing "host = '10.1.2.3'"
- WHEN the private-ip detector runs
- THEN a finding with rule_id "private-ip" and confidence 0.95 is produced

#### Scenario: RFC 1918 172.16-31.x range boundaries

- GIVEN text containing "172.16.0.5"
- WHEN the private-ip detector runs
- THEN a finding with rule_id "private-ip" is produced
- GIVEN text containing "172.31.255.255"
- WHEN the private-ip detector runs
- THEN a finding with rule_id "private-ip" is produced
- GIVEN text containing "172.32.0.1"
- WHEN the private-ip detector runs
- THEN no finding with rule_id "private-ip" is produced (outside 172.16.0.0/12)

#### Scenario: common defaults suppressed by default

- GIVEN text containing "10.0.0.1" and flag_common_defaults is false
- WHEN the private-ip detector runs
- THEN no finding is produced

#### Scenario: common defaults flagged when configured

- GIVEN text containing "10.0.0.1" and flag_common_defaults is true
- WHEN the private-ip detector runs
- THEN a finding with rule_id "private-ip" is produced

#### Boundary: excluded ranges

- True negative: 127.0.0.1 (loopback), 169.254.1.1 (link-local), 192.0.2.1/198.51.100.1/203.0.113.1 (RFC 5737), 192.0.0.1 (IETF Protocol Assignments), 255.255.255.255 (broadcast), 0.0.0.0 (zero), 8.8.8.8 (public)
- True positive: 10.1.2.3, 172.16.0.5, 192.168.10.50

#### Known tradeoff: common defaults suppression hides real infrastructure in some environments

The common defaults list (10.0.0.1, 192.168.1.1, etc.) are suppressed by default because they appear in virtually every tutorial, documentation file, and example configuration. In environments where these are actual infrastructure IPs, the user must set `flag_common_defaults = true`. This trades a small false negative risk for a large reduction in noise.
### Requirement: cidr-range-detection

The system SHALL detect a valid private CIDR range with confidence 0.95.

The system SHALL NOT detect CIDR ranges with loopback base IPs (127.0.0.0/8).

The system SHALL NOT detect CIDR ranges with RFC 5737 documentation base IPs (192.0.2.0/24).

The system SHALL NOT detect CIDR ranges with public base IPs.

Detects private CIDR notation (IP/prefix) where the base IP falls within RFC 1918 ranges. Uses `ipaddress.IPv4Network` for parsing and validates the base IP is private and not excluded. Also suppresses CIDR ranges that overlap with RFC 5737 documentation networks. Common defaults suppression does NOT apply to CIDR notation -- 10.0.0.0/16 is a real network range, not a placeholder.

#### Scenario: private CIDR detected

- GIVEN text containing "cidr = '10.0.0.0/16'"
- WHEN the cidr-range detector runs
- THEN a finding with rule_id "cidr-range" and confidence 0.95 is produced

#### Scenario: 192.168.x CIDR detected

- GIVEN text containing "subnet = '192.168.1.0/24'"
- WHEN the cidr-range detector runs
- THEN a finding with rule_id "cidr-range" is produced

#### Scenario: loopback CIDR excluded

- GIVEN text containing "lo = '127.0.0.0/8'"
- WHEN the cidr-range detector runs
- THEN no finding is produced

#### Scenario: documentation CIDR excluded

- GIVEN text containing "doc = '192.0.2.0/24'"
- WHEN the cidr-range detector runs
- THEN no finding is produced

#### Boundary: private vs public CIDR

- True positive: 10.0.0.0/16, 192.168.1.0/24, 172.16.0.0/12
- True negative: 8.8.8.0/24 (public), 127.0.0.0/8 (loopback), 192.0.2.0/24 (RFC 5737)

#### Known tradeoff: no common defaults suppression for CIDR

Unlike bare private IPs, CIDR notation like 10.0.0.0/16 is always flagged even when the base IP is in the common defaults list. CIDR notation implies a deliberate network range definition, which is meaningfully different from a placeholder IP.
### Requirement: public-ip-detection

The system SHALL detect a publicly routable IPv4 address with confidence 0.70.

The system SHALL NOT detect private IPs (RFC 1918).

The system SHALL NOT detect loopback, link-local, broadcast, or zero addresses.

The system SHALL NOT detect RFC 5737 documentation addresses.

The system SHALL NOT detect multicast (224.0.0.0/4) or reserved (240.0.0.0/4) addresses.

The system SHALL NOT detect well-known public DNS resolvers (8.8.8.8, 8.8.4.4, 1.1.1.1, 1.0.0.1, 9.9.9.9, 149.112.112.112, 208.67.222.222, 208.67.220.220) when `flag_well_known_dns` is false (the default).

The system SHALL be enabled by default when no `enabled_detectors` filter is configured.

The system SHALL NOT produce findings when disabled via `enabled_detectors`.

Detects publicly routable IPv4 addresses after excluding: private IPs (handled by private-ip detector), loopback, link-local, broadcast, zero-address, RFC 5737 documentation ranges, multicast (224.0.0.0/4), reserved (240.0.0.0/4), and well-known public DNS resolvers (8.8.8.8, 1.1.1.1, etc.). The well-known DNS exclusion is configurable via `flag_well_known_dns`.

#### Scenario: public IP detected

- GIVEN text containing "host = '13.84.33.231'"
- WHEN the public-ip detector runs
- THEN a finding with rule_id "public-ip" and confidence 0.70 is produced

#### Scenario: Google DNS excluded by default

- GIVEN text containing "dns = '8.8.8.8'" and flag_well_known_dns is false
- WHEN the public-ip detector runs
- THEN no finding is produced

#### Scenario: Cloudflare DNS excluded by default

- GIVEN text containing "dns = '1.1.1.1'" and flag_well_known_dns is false
- WHEN the public-ip detector runs
- THEN no finding is produced

#### Scenario: private IP not detected as public

- GIVEN text containing "host = '10.0.0.5'"
- WHEN both private-ip and public-ip detectors run
- THEN private-ip fires and public-ip does not

#### Boundary: excluded ranges

- True negative: 8.8.8.8 (well-known DNS), 224.0.0.1 (multicast), 240.0.0.1 (reserved), 192.0.2.1 (RFC 5737), 127.0.0.1 (loopback), 10.0.0.5 (private)
- True positive: 13.84.33.231 (routable public IP)

#### Known tradeoff: lower confidence reflects ambiguity

Confidence 0.70 is lower than private IP (0.95) because a bare public IP in code could be a third-party service, a CDN endpoint, or other non-sensitive reference. The signal is weaker but still worth flagging for review.
### Requirement: public-cidr-detection

The system SHALL detect a publicly routable CIDR range with confidence 0.75.

The system SHALL NOT detect private CIDR ranges (handled by cidr-range detector).

The system SHALL NOT detect loopback, multicast, or reserved CIDR ranges.

The system SHALL NOT detect CIDR ranges overlapping RFC 5737 documentation networks.

The system SHALL NOT detect well-known public DNS IPs in CIDR form when `flag_well_known_dns` is false.

Detects publicly routable CIDR ranges after the same exclusions as public-ip-detection plus RFC 5737 network overlap checks. Confidence 0.75 -- slightly higher than bare public IP because CIDR notation is a stronger signal of deliberate network configuration.

#### Scenario: public CIDR detected

- GIVEN text containing "net = '203.0.114.0/24'"
- WHEN the public-cidr detector runs
- THEN a finding with rule_id "public-cidr" and confidence 0.75 is produced

#### Scenario: documentation CIDR excluded

- GIVEN text containing "doc = '192.0.2.0/24'"
- WHEN the public-cidr detector runs
- THEN no finding is produced

#### Scenario: multicast CIDR excluded

- GIVEN text containing "mc = '224.0.0.0/4'"
- WHEN the public-cidr detector runs
- THEN no finding is produced

#### Scenario: private CIDR not detected as public

- GIVEN text containing "cidr = '10.0.0.0/8'"
- WHEN both cidr-range and public-cidr detectors run
- THEN cidr-range fires and public-cidr does not

#### Boundary: private vs public CIDR separation

- True positive: 203.0.114.0/24 (public, not RFC 5737)
- True negative: 10.0.0.0/8 (private), 192.0.2.0/24 (RFC 5737), 224.0.0.0/4 (multicast)

#### Known tradeoff: CIDR notation is a stronger signal than bare IP

A bare public IP may be incidental; a CIDR range implies deliberate network architecture. Confidence 0.75 vs 0.70 reflects this, but both remain in REVIEW trust level.
### Requirement: aws-arn-detection

The system SHALL detect a valid AWS ARN with confidence 0.95, except for non-S3 ARNs where the account ID segment is absent (suppressed because they do not uniquely identify an organisation) and S3 ARNs where the resource portion is a variable reference (suppressed because they contain no real bucket name).

The system SHALL validate the partition is one of: aws, aws-cn, aws-us-gov.

The system SHALL validate the service name matches [a-z0-9-]+.

The system SHALL NOT detect ARNs with invalid partitions.

The system SHALL NOT detect ARN-like strings with fewer than 6 colon-separated parts.

Detects AWS ARN (Amazon Resource Name) strings with structural validation. Parses the colon-delimited format, validates the partition (aws, aws-cn, aws-us-gov) and service name (lowercase alphanumeric with hyphens). Requires at least 6 colon-separated parts.

#### Scenario: S3 ARN detected

- GIVEN text containing "bucket = 'arn:aws:s3:::my-demo-bucket'"
- WHEN the aws-arn detector runs
- THEN a finding with rule_id "aws-arn" and confidence 0.95 is produced

#### Scenario: IAM ARN detected

- GIVEN text containing "role = 'arn:aws:iam::123456789012:role/DeployRole'"
- WHEN the aws-arn detector runs
- THEN a finding with rule_id "aws-arn" is produced

#### Scenario: China partition detected

- GIVEN text containing "arn:aws-cn:s3:::cn-demo-bucket"
- WHEN the aws-arn detector runs
- THEN a finding is produced

#### Scenario: GovCloud partition detected

- GIVEN text containing "arn:aws-us-gov:s3:::gov-demo-bucket"
- WHEN the aws-arn detector runs
- THEN a finding is produced

#### Scenario: invalid partition rejected

- GIVEN text containing "arn:notaws:s3:::something"
- WHEN the aws-arn detector runs
- THEN no finding is produced

#### Scenario: S3 ARN with Terraform variable suppressed

- GIVEN a line containing `arn:aws:s3:::${local.raw_bucket_name}`
- WHEN the aws-arn detector runs
- THEN no finding is produced

#### Scenario: S3 ARN with real bucket name flagged

- GIVEN a line containing `arn:aws:s3:::my-production-bucket`
- WHEN the aws-arn detector runs
- THEN a finding with rule_id "aws-arn" is produced

#### Scenario: IAM ARN with real account ID flagged even with variable resource

- GIVEN a line containing `arn:aws:iam::123456789012:role/${var.role}`
- WHEN the aws-arn detector runs
- THEN a finding with rule_id "aws-arn" is produced

#### Boundary: partition validation

- True positive: aws, aws-cn, aws-us-gov
- True negative: notaws, azure, gcp, aws-fake

#### Known tradeoff: no service name registry validation

The detector validates the service name format (lowercase alphanumeric with hyphens) but does not check against a list of real AWS service names. A fabricated service like "arn:aws:fakeservice:..." would still match. Confidence 0.95 is justified because the overall ARN format with valid partition is extremely specific to AWS.

#### Scenario: non-S3 ARN without account ID suppressed

- GIVEN a line containing `arn:aws:states:::aws-sdk:glue:startWorkflowRun`
- WHEN the aws-arn detector runs
- THEN no finding is produced

#### Known tradeoff: non-S3 ARN suppression when account ID is absent

When the account ID segment of an ARN is empty, only S3 ARNs with a literal bucket name are flagged. All non-S3 ARNs without an account ID are suppressed because non-S3 resource names are account-scoped and not globally unique — an ARN like `arn:aws:states:::aws-sdk:glue:startWorkflowRun` or `arn:aws:lambda:eu-west-1::function:my-func` identifies a resource type and name but not which organisation owns it. Only S3 bucket names are globally unique across AWS, so an S3 ARN with a literal bucket name always reveals organisation-specific infrastructure regardless of whether an account ID is present. ARNs where the account ID segment is empty and the resource portion contains a variable reference pattern (`${...}`, `{{...}}`, `$(...)`) are also suppressed — they are IaC templates (Terraform, Helm, shell scripts) that expose no real infrastructure detail. A non-empty account ID segment overrides all suppression: if the account ID is a real 12-digit number the ARN is always flagged regardless of service or resource content.

#### Known tradeoff: S3 ARN with literal prefix and variable suffix is suppressed

`arn:aws:s3:::company-prod-${var.env}` is suppressed because `_VAR_PATTERN` matches `${var.env}` in the resource portion. However, `company-prod-` is a literal organisational naming prefix that reveals real infrastructure context. The detector cannot distinguish a meaningful prefix from a generic one without organisational knowledge, so the entire ARN is suppressed on any variable match in the resource. Users whose naming conventions embed sensitive context in the literal bucket prefix should add an allow-list entry for the pattern or flag the prefix string via a separate rule.
### Requirement: aws-account-id-detection

The system SHALL detect a 12-digit number with confidence 0.85 when the line contains a recognized AWS context keyword.

The system SHALL NOT detect a bare 12-digit number without a context keyword on the same line.

The system SHALL match context keywords case-insensitively.

Detects 12-digit numbers as potential AWS account IDs, but only when the surrounding line contains a context keyword (account, aws, arn, account_id, AccountId, etc.). Without context keywords, a bare 12-digit number is suppressed -- this is critical to avoid flagging timestamps, order IDs, and other large numbers.

#### Scenario: 12-digit with account_id keyword detected

- GIVEN text containing 'account_id = "123456789012"'
- WHEN the aws-account-id detector runs
- THEN a finding with rule_id "aws-account-id" and confidence 0.85 is produced

#### Scenario: bare 12-digit number not detected

- GIVEN text containing only "123456789012" with no context keyword
- WHEN the aws-account-id detector runs
- THEN no finding is produced

#### Scenario: account ID within ARN context

- GIVEN text containing "arn:aws:iam::123456789012:role/DeployRole"
- WHEN both aws-arn and aws-account-id detectors run
- THEN at least one of aws-arn or aws-account-id produces a finding

#### Boundary: context keywords

- Recognized: account, aws, arn, Account, ACCOUNT, AWS, ARN, account.id, account_id, AccountId (all case-insensitive)
- Not recognized: lines with only "timeout", "order_id", "timestamp" -- these suppress the finding

#### Known tradeoff: keyword gating misses account IDs in uncommon contexts

An AWS account ID on a line without any recognized keyword (e.g., in a bare YAML list of numbers) will be missed. This is acceptable because the false positive rate of ungated 12-digit numbers is extremely high (timestamps, order IDs, phone numbers, etc.).
### Requirement: cloud-resource-id-detection

The system SHALL detect resource IDs matching a known prefix followed by 8-17 hex characters with confidence 0.92.

The system SHALL NOT detect prefix+hex strings with fewer than 8 hex characters.

Detects AWS cloud resource IDs by matching known prefixes (i-, sg-, vpc-, subnet-, ami-, vol-, snap-, eni-, igw-, rtb-, acl-, nat-) followed by 8-17 hexadecimal characters. No additional validation beyond the regex -- the prefix+hex format is nearly unique to AWS.

#### Scenario: EC2 instance ID detected

- GIVEN text containing "instance = 'i-0abcdef1234567890'"
- WHEN the cloud-resource-id detector runs
- THEN a finding with rule_id "cloud-resource-id" and confidence 0.92 is produced

#### Scenario: security group ID detected

- GIVEN text containing "sg = 'sg-12345678'"
- WHEN the cloud-resource-id detector runs
- THEN a finding is produced

#### Scenario: VPC ID detected

- GIVEN text containing "vpc = 'vpc-abcdef01'"
- WHEN the cloud-resource-id detector runs
- THEN a finding is produced

#### Scenario: AMI ID detected

- GIVEN text containing "ami = 'ami-0123456789abcdef0'"
- WHEN the cloud-resource-id detector runs
- THEN a finding is produced

#### Scenario: too-short hex suffix rejected

- GIVEN text containing "ref = 'i-abc'"
- WHEN the cloud-resource-id detector runs
- THEN no finding is produced

#### Boundary: prefix coverage

- True positive: i-, sg-, vpc-, subnet-, ami-, vol-, snap-, eni-, igw-, rtb-, acl-, nat- (each with 8+ hex chars)
- True negative: i-abc (too short), unknown-prefix-abcdef01 (unrecognized prefix)

#### Known tradeoff: no live validation of resource existence

The prefix+hex pattern is structurally unique to AWS but the detector cannot confirm the resource exists. Confidence 0.92 reflects the very low false positive rate of this format.
### Requirement: internal-hostname-detection

The system SHALL detect a hostname with 3+ labels ending in a known internal suffix with confidence 0.85.

The system SHALL NOT detect two-label hostnames like "node.internal" or "pkg.local" (likely code references).

The system SHALL NOT detect "localhost", "localhost.local", or "localhost.localdomain".

The system SHALL detect Kubernetes service DNS names (e.g., redis.default.svc.cluster.local).

Detects FQDNs ending in known internal suffixes (.internal, .local, .corp, .lan, .private, .intranet, .svc.cluster.local). Requires at least three labels (e.g., server01.corp.internal) to avoid matching code references like "pkg.local" or "node.internal". Excludes localhost and localhost.local via explicit checks.

#### Scenario: internal FQDN detected

- GIVEN text containing "host = 'server01.corp.internal'"
- WHEN the internal-hostname detector runs
- THEN a finding with rule_id "internal-hostname" and confidence 0.85 is produced

#### Scenario: .local FQDN detected

- GIVEN text containing "svc = 'myapp.office.local'"
- WHEN the internal-hostname detector runs
- THEN a finding is produced

#### Scenario: .corp requires 3+ labels

- GIVEN text containing "db = 'db01.corp'"
- WHEN the internal-hostname detector runs
- THEN no finding is produced (only 2 labels)
- GIVEN text containing "db = 'db01.us-east.corp'"
- WHEN the internal-hostname detector runs
- THEN a finding is produced (3 labels)

#### Scenario: two-label code reference not matched

- GIVEN text containing "ref = 'node.internal'"
- WHEN the internal-hostname detector runs
- THEN no finding is produced

#### Scenario: Kubernetes svc.cluster.local detected

- GIVEN text containing "redis://redis.default.svc.cluster.local:6379"
- WHEN the internal-hostname detector runs
- THEN a finding is produced

#### Scenario: localhost variants excluded

- GIVEN text containing "localhost", "localhost.local", or "localhost.localdomain"
- WHEN the internal-hostname detector runs
- THEN no finding is produced for any of them

#### Boundary: label count and suffix matching

- True positive: server01.corp.internal (3 labels), myapp.office.local, db01.us-east.corp, redis.default.svc.cluster.local
- True negative: node.internal (2 labels), pkg.local (2 labels), db01.corp (2 labels), localhost, localhost.local, localhost.localdomain

#### Known tradeoff: two-label suppression misses some real short hostnames

A real hostname like "db.local" would be suppressed because the detector requires 3+ labels. This is acceptable because the overwhelming majority of two-label .local/.internal references in code are package imports, module references, or documentation, not real hostnames.
### Requirement: env-url-detection

The system SHALL detect a URL with a recognized environment keyword as a complete subdomain label with confidence 0.75.

The system SHALL NOT detect URLs with the keyword as a substring of a larger label (e.g., "developer.mozilla.org").

The system SHALL NOT detect URLs on RFC 2606 reserved TLDs or example.com/org/net domains.

The system SHALL NOT detect bare hostnames without http:// or https:// scheme.

Detects URLs with environment-indicating subdomain keywords: staging, dev, development, test, preprod, uat, acceptance, sandbox. The keyword must be a complete dot-separated subdomain label (e.g., "dev.myapp.com" matches but "developer.mozilla.org" does not). Requires http:// or https:// scheme. Excludes RFC 2606 reserved TLDs (.test, .example, .invalid, .localhost) and reserved domains (example.com, example.org, example.net).

#### Scenario: staging URL detected

- GIVEN text containing "endpoint = 'https://staging.myapp.com/api'"
- WHEN the env-url detector runs
- THEN a finding with rule_id "env-url" and confidence 0.75 is produced

#### Scenario: dev URL detected

- GIVEN text containing "url = 'https://dev.myapp.com'"
- WHEN the env-url detector runs
- THEN a finding is produced

#### Scenario: example.com excluded

- GIVEN text containing "url = 'https://dev.example.com'"
- WHEN the env-url detector runs
- THEN no finding is produced

#### Scenario: reserved TLD excluded

- GIVEN text containing "url = 'https://myapp.test'"
- WHEN the env-url detector runs
- THEN no finding is produced

#### Scenario: bare hostname without scheme not matched

- GIVEN text containing "host = 'staging.myapp.com'"
- WHEN the env-url detector runs
- THEN no finding is produced

#### Boundary: keyword matching strictness

- True positive: dev.myapp.com, staging.api.corp.com, test.internal.example-corp.com
- True negative: developer.mozilla.org ("developer" contains "dev" but is not the label "dev"), testcontainers.org, devcenter.heroku.com, devops-handbook.example.com

#### Known tradeoff: weakest signal among infrastructure detectors

Confidence 0.75 is the lowest of any infrastructure detector because a URL like "https://test.myapp.com" could be a legitimate public-facing test environment that the organization intentionally exposes. The keyword alone is suggestive, not definitive.
### Requirement: internal-domain-detection

The system SHALL detect hostnames matching any configured internal domain glob pattern with confidence 0.85.

The system SHALL NOT produce findings when no `internal_domains` are configured.

The system SHALL match patterns case-insensitively.

Detects hostnames matching user-configured glob patterns for organization-specific internal domains (e.g., *.corp.acme.com, *.internal.acme.com). The detector is only active when `internal_domains` is configured with at least one pattern. Uses `fnmatch.translate` to convert globs to regex, then matches case-insensitively against FQDNs found in the text.

#### Scenario: configured domain detected

- GIVEN internal_domains configured as ["*.corp.acme.com"] and text containing "api.corp.acme.com"
- WHEN the internal-domain detector runs
- THEN a finding with rule_id "internal-domain" and confidence 0.85 is produced

#### Scenario: non-matching domain not detected

- GIVEN internal_domains configured as ["*.corp.acme.com"] and text containing "api.corp.other.com"
- WHEN the internal-domain detector runs
- THEN no finding is produced

#### Boundary: configuration dependency

- The internal-domain detector is absent from the detector list when internal_domains is empty or unconfigured
- Multiple glob patterns are supported and matched independently

#### Known tradeoff: relies on user to configure patterns

This detector produces zero findings without configuration. There is no heuristic to automatically discover internal domains. This is by design -- organizational domain patterns are too varied to guess.
### Requirement: false-positive-suppression

The system SHALL NOT produce findings for loopback addresses (127.0.0.1) or bind-all (0.0.0.0).

The system SHALL NOT produce findings for large numbers without AWS context keywords (timestamps, order IDs).

The system SHALL NOT produce findings for reserved/example URLs (example.com, .test TLD).

The system SHALL NOT produce findings for RFC 5737 documentation IPs and CIDRs or IETF Protocol Assignments (192.0.0.0/24).

The system SHALL NOT produce findings for developer URLs where the keyword is a substring (developer.mozilla.org, testcontainers.org, devcenter.heroku.com).

The system SHALL NOT produce findings for Java/Python import statements that resemble internal hostnames (org.internal.utils.Helper, pkg.local, node.internal).

The system SHALL NOT produce findings for version-like strings in Dockerfiles (FROM python:3.13.1).

The system SHALL NOT produce findings for short two-label hostname-like code references (node.internal, pkg.local).

The infrastructure plugin suppresses common code patterns that superficially match detector regexes but are not real infrastructure data. This suppression is achieved through a combination of: excluded IP ranges (loopback, link-local, broadcast, RFC 5737 documentation), context keyword gating (AWS account IDs), label count requirements (internal hostnames), subdomain label matching (environment URLs), and the inherent regex specificity of each pattern.

#### Scenario: common code patterns produce zero findings

- GIVEN a file containing: loopback IPs, bind-all, port numbers, timestamps, order IDs, example.com URLs, RFC 5737 IPs, developer.mozilla.org, testcontainers.org, devcenter.heroku.com, devops-handbook.example.com, Java imports like "org.internal.utils.Helper", Python imports like "from pkg.local import Settings", method calls like "node.internal.cleanup()", short hostname refs "node.internal"/"pkg.local", Dockerfile version "FROM python:3.13.1", Kubernetes docs URL
- WHEN all detectors run
- THEN zero findings are produced

#### Boundary: false positive categories

- IP false positives: loopback, broadcast, zero, link-local, RFC 5737, well-known DNS
- Number false positives: timestamps, order IDs, port numbers (not 12-digit, so never match account-id regex)
- URL false positives: example.com, .test TLD, developer.mozilla.org (keyword substring)
- Hostname false positives: pkg.local, node.internal (2-label), org.internal.utils.Helper (Java import)
- Version false positives: FROM python:3.13.1 (Dockerfile version strings)

#### Known tradeoff: suppression relies on regex specificity, not file-type awareness

The plugin does not inspect file type or language context to suppress false positives. Instead, each detector's regex and validator are designed to be specific enough to avoid common patterns. A file containing unusual content that happens to match a detector pattern and pass all validation will produce a finding. This is by design -- context-based suppression is deferred to the pipeline's context-adjustment phase.
### Requirement: plugin-configuration

The system SHALL accept `enabled_detectors` (list of detector IDs) to restrict which detectors are active. When unset, all detectors run.

The system SHALL accept `max_file_size` (integer, bytes) to skip files exceeding the limit. Default: 16,000,000 (16 MB).

The system SHALL accept `internal_domains` (list of glob strings) to enable the internal-domain detector.

The system SHALL accept `flag_common_defaults` (boolean, default false) to control whether common default IPs are flagged.

The system SHALL accept `flag_well_known_dns` (boolean, default false) to control whether well-known public DNS resolvers are flagged.

The system SHALL satisfy the ScannerPlugin protocol with name "infrastructure", a semver version, and categories [INFRASTRUCTURE].

The system SHALL skip binary files and files exceeding max_file_size without error.

The system SHALL produce no findings and no errors when given an empty file list.

The system SHALL produce findings with correct metadata: category INFRASTRUCTURE, plugin "infrastructure", non-empty file_path, non-null line_number, positive confidence.

The system SHALL expose a `config_schema()` classmethod returning ConfigOption descriptors for all five options.

The infrastructure plugin exposes five configuration options that control detection behavior. All are optional with sensible defaults.

#### Scenario: default configuration scans all detectors

- GIVEN configure({}) is called
- WHEN a file with infrastructure data is scanned
- THEN findings from all detector types are possible

#### Scenario: enabled_detectors restricts output

- GIVEN configure({"enabled_detectors": ["private-ip"]}) is called
- WHEN a file with both private IPs and AWS ARNs is scanned
- THEN only private-ip findings are produced

#### Scenario: internal_domains activates internal-domain detector

- GIVEN configure({"internal_domains": ["*.infra.example-corp.com"]}) is called
- WHEN a file with "db01.infra.example-corp.com" is scanned
- THEN an internal-domain finding is produced

#### Scenario: binary files produce no findings

- GIVEN a binary file (see `binary-detection` in `shared-fileutil`) that holds IP addresses
- WHEN the plugin scans it
- THEN no findings are produced

#### Scenario: text with a stray NUL byte is scanned

- GIVEN a text file with one NUL byte in front of an IP address
- WHEN the plugin scans it
- THEN the finding for the IP address is produced

#### Scenario: oversized files are skipped

- GIVEN max_file_size is set to 20 bytes and a file exceeds that
- WHEN the plugin scans it
- THEN no findings are produced

#### Boundary: protocol compliance

- name: "infrastructure"
- categories: [Category.INFRASTRUCTURE]
- Satisfies ScannerPlugin protocol (isinstance check)
