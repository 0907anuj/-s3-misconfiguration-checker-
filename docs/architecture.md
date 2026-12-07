# Architecture

## Decision

The scanner consists of a CLI, read-only AWS collectors, deterministic rules, a JSON report, and an optional self-contained HTML rendering. A separate static GitHub Pages showcase uses synthetic examples. An optional loopback-only API bridges the public page to the operator's local scanner; it uses the local AWS credential chain, a process-random token, and explicit CORS origins, and stores no report. It is not a shared hosted scanner and has no user database or centralized credentials.

## Components and data flow

```text
Public static site (synthetic demo) --HTTPS + explicit origin--> local API (127.0.0.1)
                                                             | token + expected account ID
                                                             v
Approved local AWS profile -> STS identity -> account guard
                                      |
                       S3 read-only collectors
                       Access Analyzer findings (optional)
                       Macie aggregate findings (later)
                                      |
                         normalized evidence
                                      |
                    rules + correlation (local)
                                      |
                     terminal / local JSON+HTML / browser response
```

1. Parse scope/output options.
2. Resolve credentials via standard boto3 provider; call STS `GetCallerIdentity`.
3. Stop before S3 calls if the account is not allow-listed.
4. Collect bucket configuration and record collected/absent/denied/unsupported state.
5. Optionally read existing Access Analyzer findings; never create, modify, archive, or delete analyzers/findings.
6. Normalize evidence with source, resource, principal/group, access type, time, and completeness.
7. Evaluate versioned rules locally. Keep AWS conclusions distinct from SEDA heuristics.
8. Write local report with scope, coverage, and limits.

Macie is deferred. If approved, SEDA consumes aggregate results only. Macie itself can inspect selected objects through its AWS service role; this requires explicit organizational/privacy/cost approval. SEDA must never retrieve those objects or copy samples/content.

## Proposed package structure

```text
src/s3check/
  cli.py                  arguments, confirmation, exit status
  scope.py                approved-account guard
  aws_session.py          SDK session and caller identity
  collectors/s3.py        bucket configuration only
  collectors/analyzer.py  existing findings, read-only
  collectors/macie.py     later aggregate results only
  models.py               evidence, finding, scan and coverage types
  rules/                  pure deterministic rules by stable ID
  correlate.py            principal/resource/access/classification joins
  reporting/json.py       versioned JSON
  reporting/terminal.py   clear summary
  reporting/html.py       later, locally generated/escaped report
  schemas/                report schema
```

Current source is an early prototype and does not implement this full structure.

## Technology

- Python 3.11+ and boto3, matching the existing code.
- Standard library argparse/dataclasses/json for MVP.
- No database initially; report is a local immutable artifact.
- No frontend framework until interactive dashboard is an approved requirement.
- Local HTML later must escape all AWS strings, avoid remote scripts/CDNs, and use a restrictive content security policy.

## Access-path evidence model

`Principal or public/external group -> grant mechanism -> bucket -> access type -> classification signal`

Evidence ranking: (1) AWS Access Analyzer finding, preserving scope/status/time; (2) directly observed AWS S3 configuration, not a full authorization conclusion; (3) SEDA heuristic correlation, clearly labeled inferred. Access Analyzer supports external S3 findings and, when configured, internal access paths for selected resources. It is regional/asynchronous. SEDA must not claim to replicate AWS authorization evaluation.

## Authentication and authorization

MVP has no SEDA accounts. The local operator's AWS CLI/SSO profile authenticates to AWS. Enforce account allow-list before collection. Do not accept keys as flags, persist tokens, assume arbitrary roles, or follow privilege paths. A future hosted app needs a separate threat model and tenant-isolation design.

## Integrations and boundaries

- AWS S3/STS: allow-listed configuration reads only.
- IAM Access Analyzer: read existing findings only; account owner configures analyzers.
- Macie: later, approved aggregate finding consumption only; service-side data analysis needs explicit approval.
- MinIO: optional local S3 API compatibility; it does not represent AWS IAM, BPA inheritance, Organizations, Access Analyzer, or Macie.
- Trivy/ScoutSuite: baseline comparison only, not runtime dependencies.

## Errors, coverage, security

Collector state is `collected`, `not_configured`, `not_applicable`, `denied`, `unsupported`, `stale`, or `error`. Errors never become pass. Identity/scope errors stop the scan; bucket failures yield partial reports. Retry only idempotent reads with bounded backoff. Use least privilege and a reviewed API allow-list. Redact secrets, minimize policy evidence, protect reports, and do not upload telemetry by default. Test with synthetic fixtures and an isolated lab.
