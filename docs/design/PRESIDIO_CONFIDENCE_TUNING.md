# Presidio Confidence Tuning

## Problem

Presidio was flagging Dutch connector words combined with technical acronyms as person names at confidence levels high enough to affect TLP classification. Examples:
- "Het IAM" detected at 0.72 confidence (REVIEW) → affects TLP
- "De API", "Van AWS" → similar false positives

The root cause: confidence levels were too high across the board, with even marginal structural matches (Tier 3) reaching the REVIEW band (≥0.6).

## Solution

Implemented a two-part approach:

### 1. Tiered Confidence Reduction

Reduced base confidence across all tiers to better reflect evidence strength:

| Tier | Criteria | Before | Adjustment | After | Trust Level |
|------|----------|--------|------------|-------|-------------|
| 1 | Multi-word + context keyword | 0.90 | -0.05 | 0.85 | CONFIRMED |
| 2 | 3+ words OR 2+ significant words | 0.82 | -0.12 | 0.70 | REVIEW |
| 3 | 2 words, 1 significant word | 0.72 | -0.20 | 0.52 | LOW |

This pushes marginal structural matches (Tier 3) below the REVIEW threshold, preventing them from affecting TLP classification.

### 2. Technical Term Confidence Penalty

Added `_TECHNICAL_TERMS` frozenset (81 terms) covering:
- Code/tech terms: api, token, handler, session, manager, controller
- Cloud platforms: iam, aws, s3, ec2, gcp, azure
- Container/orchestration: k8s, kubernetes, docker
- Infrastructure as Code: terraform
- Auth/security: oauth, jwt, ldap, sso, mfa
- General tech: sdk, cli, url, ssh, vpn

Any PERSON finding containing these words receives a **-0.25 confidence penalty** (applied once per match, case-insensitive).

**Design choice: Penalty vs Rejection**

We apply a confidence penalty rather than rejecting matches entirely. This provides better transparency and lower false negative risk:
- Edge cases like "Jan Lambda" (real surname) remain visible at LOW confidence for human review
- Aligns with Zeppelin's "when in doubt, flag it" philosophy
- Users see what was detected and why confidence is low (logged in debug mode)

## Impact

**Before:**
- "Het IAM" → 0.72 REVIEW → affects TLP ❌

**After:**
- "Het IAM" → 0.52 (Tier 3) - 0.25 (penalty) = 0.27 LOW → does not affect TLP ✅
- "Jan Lambda" → 0.70 (Tier 2) - 0.25 (penalty) = 0.45 LOW → visible for review ✅
- "Jan de Vries" → 0.70 (Tier 2), no penalty → REVIEW ✅

## Validation

- ✅ 214/214 tests passing
- ✅ 21/21 real person names detected on sample data (zero false negatives)
- ✅ Zero false positives from technical terms
- ✅ Confidence tiers map correctly to trust levels
- ✅ Edge cases visible at appropriate confidence, not silently suppressed

## Implementation Details

**Location:** `src/zeppelin/plugins/presidio_pii.py`

**Key changes:**
1. Added `_TECHNICAL_TERMS` frozenset (lines 258-343)
2. Modified `_person_confidence()` method with tiered adjustments (lines 608-672)
3. Technical term penalty logic in `_person_confidence()` (lines 657-670)
4. Suppressed Presidio analyzer logging to ERROR level (line 391)
5. Version bumped to 0.2.0 (line 360)

**Test coverage:**
- `test_technical_acronym_confidence_penalty()` - Tests "Het IAM", "De API", "Van AWS" patterns
- `test_denylist_penalty_order()` - Verifies penalty applies after tier adjustment
- `test_jan_lambda_edge_case()` - Tests edge case where real person has technical term surname
- `test_multiple_penalty_words()` - Verifies "API Token Manager" gets ONE penalty, not cumulative
- `test_penalty_terms_case_insensitive()` - Verifies case-insensitive matching
- `test_context_boost_plus_penalty()` - Verifies context boost AND penalty can coexist

## Recovered Names

A multi-word PERSON entity that fails name validation is not reported as a whole. The names inside it are (spec `plugins-presidio-pii`, requirement `name-recovery`). They get the same tiers, penalties and NER score cap as any other PERSON match, computed from the name and the line it is on.

**Why no discount.** A recovered name has the same two pieces of evidence: the model tagged a person there, and the text passes name validation. The boundary errors come from the characters around the name (markers, addresses, line ends), not from doubt about the name. A useful discount would move real names from REVIEW (0.70) to LOW, where they no longer affect the TLP.

**Signals checked for a narrower discount.** Neither holds up:
- The share of the entity that the name covers does not separate names from non-names.
- Names from entities that span lines looked weak on one third-party sample, but most of the non-names came from a single data file.

**Known weak spots.**
- Entities that span several lines.
- An added language model. On this repository, 3 of the 16 names recovered at REVIEW or higher with `en` are not names (19%, against 22% for entities accepted as a whole). With `nl` added it is 24 of 45 (53%, against 12%), 17 of them one product name. A third-party sample showed the opposite (3 of 161), so the share depends on what the files contain.

## Similar Patterns Addressed

All **connector + acronym** patterns now penalized to ~0.27 confidence (LOW):
- Het IAM, De API, Van AWS, Het SSO, De LDAP

All **two-word technical terms** penalized to ~0.45 confidence (LOW):
- API Manager, AWS Lambda, OAuth Token, Session Manager

Real names preserved at appropriate confidence:
- Het Vries → 0.52 LOW (Tier 3, no penalty)
- Jan de Vries → 0.70 REVIEW (Tier 2, no penalty)
- Klaus Mueller → 0.70 REVIEW (Tier 2, no penalty)
