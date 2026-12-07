# Detection Rules and Interpretation

## Core distinction

SEDA reports configuration risk and evidence, not confirmed data theft or internet reachability. Keep AWS analyzer conclusions, observed configuration, and SEDA inference visibly distinct.

## Statuses

| Status | Meaning |
|---|---|
| `FAIL` | Evidence meets a defined risky configuration condition; not proof access occurred. |
| `REVIEW` | Intent, effective controls, or context requires a person. |
| `PASS` | This narrow check was collected and its expected condition met. |
| `UNKNOWN` | Evidence is missing, denied, stale, or incomplete. |
| `NOT_APPLICABLE` | Check does not apply, such as ACL review when ACLs are disabled. |

Severity (`CRITICAL` to `INFO`) is distinct from confidence (`HIGH`, `MEDIUM`, `LOW`).

## Rules

### S3-BPA-ACCOUNT-ALL-ENABLED / S3-BPA-BUCKET-ALL-ENABLED

Record `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, and `RestrictPublicBuckets` at account and bucket levels separately. AWS applies the most restrictive applicable combination across organization/account/bucket/access point. Do not infer unseen organization settings.

### S3-POLICY-PUBLIC

Use AWS `GetBucketPolicyStatus` and/or Access Analyzer evidence. Wildcard text alone is not enough; conditions, scope, and mitigations matter. If retrieving policy for evidence, retain only the minimum relevant statement and protect the report. Local heuristic flags are `REVIEW`; preserve AWS analyzer status/scope/time.

### S3-ACL-PUBLIC

When ACLs are enabled, identify grants to `AllUsers`/`AuthenticatedUsers`; distinguish read, write, and full control. Contextualize with BPA. When Bucket owner enforced disables ACLs, use `NOT_APPLICABLE`.

### S3-EXTERNAL-SHARE

Import active IAM Access Analyzer findings for public/cross-account S3 access. Show finding type, principal/account, mechanism, access type, region, status, and analyzed time where provided. Never query external accounts or test the path.

### S3-INTERNAL-ACCESS-PATH (later)

Display IAM Access Analyzer internal findings for explicitly selected resources to support least-privilege review. Do not assume a role or use permissions.

### S3-PRIVILEGED-IDENTITY-PATH (later, scoped)

Report broad/high-impact permissions from approved policy analysis/analyzer output for review. Never exercise permissions, retrieve secrets, enumerate credentials, or attempt admin access.

### S3-SENSITIVE-DATA-SIGNAL (later)

Consume approved Macie aggregate/findings. Show category, approximate count/score, bucket, and source time. Never store object names, samples, snippets, or content. No Macie result means “not assessed,” not “no sensitive data.” Do not infer medical/financial/identity types from names alone.

Encryption, versioning, logging, and ownership are context/hygiene, not proof of public exposure.

## Required evidence fields

Rule ID/version, status, severity, confidence, resource, principal/group, access type, policy/ACL/analyzer source, time, BPA/mitigation context, collection state, rationale, recommended human action, and limitation.
