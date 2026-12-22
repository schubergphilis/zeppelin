# Security Policy

## Reporting a vulnerability

**Do not open a public issue for a security problem.** Report it privately, through either channel:

- Use [Report a vulnerability](https://github.com/schubergphilis/zeppelin/security/advisories/new) on the repository's Security tab. The report is visible only to you and the maintainers.
- Email **abuse@schubergphilis.com** with `[zeppelin]` in the subject line.
- If you want to encrypt the report, use the PGP key at <https://keybase.io/schubergphilis/pgp_keys.asc>.

The full Schuberg Philis vulnerability disclosure policy is at <https://schubergphilis.com/en/security>. Reporters can be credited in the [security hall of fame](https://schubergphilis.com/en/security-hall-of-fame).

## Missed detections are security issues

Zeppelin decides whether a repository is safe to hand to AI tooling. A missed secret, a missed piece of personal data, or a wrong GREEN verdict (a false negative) is therefore treated as a security issue, not as an ordinary bug.

Report missed detections through one of the private channels above, not through a public issue. Include:

- what Zeppelin should have found and which rule you expected to fire (secret type, PII type, or infrastructure detail)
- the file type and context where it appears (source file, `.env`, CSV export, Terraform, log, and so on)
- a **synthetic** minimal reproduction, and the Zeppelin version and command you ran

False positives (Zeppelin flagged something it should not have) are not security issues. Use the detection report issue form for those.

## Never send real data

**Do not paste real secrets or real personal data into an issue, a pull request, a vulnerability report, or an email.** Build the reproduction from fake values that have the same structure, for example a made-up token with the right prefix and length, or a test ID that passes the checksum but belongs to nobody. If a real credential was ever exposed while you investigated, revoke it first.

## Supported versions

Only the latest release is supported. Releases are tagged `vX.Y.Z` on GitHub. Fixes are not backported to older tags.

## Scope

Zeppelin runs fully locally and sends no scanned data to any external service. In scope are flaws in Zeppelin itself, for example:

- a missed detection or a wrong classification, as described above
- a way for a crafted repository to make Zeppelin execute code, write outside the scanned path, or hide findings
- exposing matched secrets or personal data unmasked in logs, reports, or cache files

Vulnerabilities in third-party dependencies such as Gitleaks, Presidio, or spaCy should be reported to those projects. Tell us as well if Zeppelin's pinned version is affected.
