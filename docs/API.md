# Application Interface

## Optional local browser API

The command-line interface remains the primary scanner. The optional FastAPI service is a loopback bridge for the hosted static site: it binds only to `127.0.0.1`, does not accept AWS credentials or profile names from the request, and reads AWS credentials from the operator's local boto3 credential chain (or `SEDA_AWS_PROFILE`). Each process generates a random access token. Browser origins must be explicitly listed in `SEDA_ALLOWED_ORIGINS`; wildcard CORS is rejected. The service has no database and does not persist reports. Responses are returned to the browser that initiated the scan, so treat that browser session and any downloaded report as sensitive.

Endpoints:

- `GET /health`: returns local service readiness; no AWS calls.
- `POST /scan`: requires `X-SEDA-Token` and JSON `{"expected_account":"123456789012"}`. Account ID validation runs before scanning. One scan at a time is allowed.

The expected-account check is a safety guard, not authorization. Obtain account-owner approval before scanning. Never expose the API on a public interface, embed the token in site code, put AWS keys in a request, or deploy the service to a public host as-is. Public static hosting cannot itself run this backend; visitors who want real findings run it on their own machine.

## CLI contract

```text
s3check scan --profile internship-lab --expected-account 123456789012 --output report.json --html-output report.html
```

The caller identity must match the exact 12-digit `--expected-account`; otherwise the scan stops before S3 collection. Credentials must never be accepted as arguments. Optional flags may restrict regions/services once those are supported.

`--html-output` is optional. When provided, it writes a self-contained HTML rendering of the same collected report; the scan is performed once. Treat both outputs as sensitive local files.

## JSON report

The current prototype emits these schema fields in addition to compatibility fields (`version`, `scanned_at`, `account_id`, `account_findings`, `bucket_count`, and `buckets`): `schema_version`, `tool`, `scan_id`, `started_at`, `completed_at`, `account`, `caller_arn`, `scope`, `coverage`, `resources`, `findings`, and `limitations`.

Each finding includes: `id`, `rule_id`, `title`, `status`, `severity`, `confidence`, `observed_at`, `evidence`, `recommendation`, `caveat`, and `limitations`. Resource/principal/access-path fields remain planned for Access Analyzer integration.

Errors use a safe code/category and do not serialize credentials, raw exception traces, or unrelated policy content. `UNKNOWN` is represented explicitly.

## Browser integration

The static showcase continues to use its clearly labeled synthetic fixture. The live-scan panel only targets localhost and requires the operator's local token and expected account ID. CORS and the token are defense-in-depth for a loopback service; they do not replace keeping the backend bound to loopback and using an approved AWS role.
