"""Command line entry point for the read-only S3 checker."""

from __future__ import annotations

import argparse
import html
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import boto3
from botocore.exceptions import BotoCoreError, ClientError

BPA_KEYS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def _error_code(error: ClientError) -> str:
    return error.response.get("Error", {}).get("Code", "ClientError")


def _finding(rule_id: str, title: str, status: str, severity: str, evidence: Any,
             recommendation: str, caveat: str = "") -> dict[str, Any]:
    return {
        "id": rule_id,
        "rule_id": rule_id,
        "title": title,
        "status": status,
        "severity": severity,
        "confidence": "MEDIUM",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "evidence": evidence,
        "recommendation": recommendation,
        "caveat": caveat,
        "limitations": [caveat] if caveat else [],
    }


def _collect(client: Any, operation: str, **kwargs: Any) -> tuple[Any | None, str | None]:
    try:
        return getattr(client, operation)(**kwargs), None
    except ClientError as exc:
        return None, _error_code(exc)
    except BotoCoreError as exc:
        return None, type(exc).__name__


def _list_bucket_names(s3: Any) -> list[str]:
    """Return all bucket names through the SDK paginator."""
    names: list[str] = []
    paginator = s3.get_paginator("list_buckets")
    for page in paginator.paginate():
        names.extend(item["Name"] for item in page.get("Buckets", []))
    return names


def _scan_bucket(s3: Any, name: str, account_bpa: dict[str, bool] | None) -> dict[str, Any]:
    result: dict[str, Any] = {"name": name, "findings": [], "checks": {}}
    findings = result["findings"]

    bpa_response, error = _collect(s3, "get_public_access_block", Bucket=name)
    bucket_bpa = None
    if bpa_response:
        bucket_bpa = bpa_response.get("PublicAccessBlockConfiguration", {})
        result["checks"]["bucket_public_access_block"] = {"state": "collected", "values": bucket_bpa}
    elif error == "NoSuchPublicAccessBlockConfiguration":
        bucket_bpa = {}
        result["checks"]["bucket_public_access_block"] = {"state": "not_configured"}
    else:
        result["checks"]["bucket_public_access_block"] = {"state": "unknown", "error": error}

    if bucket_bpa is not None:
        missing = [key for key in BPA_KEYS if bucket_bpa.get(key) is not True]
        effective_account_all = account_bpa is not None and all(account_bpa.get(key) is True for key in BPA_KEYS)
        if missing:
            findings.append(_finding(
                "S3-BPA-BUCKET-ALL-ENABLED", "Bucket Block Public Access is not fully enabled",
                "REVIEW", "MEDIUM", {"disabled_or_unset": missing, "account_bpa_all_enabled": effective_account_all},
                "Review the intended access model and enable all four settings where public access is not required.",
                "Account or organization controls can provide stronger effective protection than this bucket-level setting.",
            ))
        else:
            findings.append(_finding("S3-BPA-BUCKET-ALL-ENABLED", "All bucket Block Public Access settings are enabled",
                                     "PASS", "INFO", bucket_bpa, "Keep the settings enabled unless an approved workload requires otherwise."))

    policy_status, error = _collect(s3, "get_bucket_policy_status", Bucket=name)
    if policy_status:
        is_public = policy_status.get("PolicyStatus", {}).get("IsPublic")
        result["checks"]["bucket_policy_status"] = {"state": "collected", "is_public": is_public}
        if is_public:
            account_all = account_bpa is not None and all(account_bpa.get(key) is True for key in BPA_KEYS)
            bucket_all = bucket_bpa is not None and all(bucket_bpa.get(key) is True for key in BPA_KEYS)
            findings.append(_finding(
                "S3-POLICY-PUBLIC", "Bucket policy is classified as public",
                "REVIEW", "HIGH",
                {"aws_policy_status_is_public": True, "account_bpa_all_enabled": account_all,
                 "bucket_bpa_all_enabled": bucket_all},
                "Review the policy's principals, actions, resources, and conditions; narrow or remove public access if it is not intentional.",
                "This configuration signal does not prove internet reachability. Account, bucket, organization, or access point Block Public Access controls may affect effective access.",
            ))
        else:
            findings.append(_finding("S3-POLICY-PUBLIC", "Bucket policy is not classified as public", "PASS",
                                     "INFO", {"aws_policy_status_is_public": False}, "Reassess if the policy changes."))
    elif error == "NoSuchBucketPolicy":
        result["checks"]["bucket_policy_status"] = {"state": "not_configured"}
        findings.append(_finding("S3-POLICY-PUBLIC", "No bucket policy is configured", "PASS", "INFO",
                                 {"policy": "absent"}, "Continue to review ACL and identity-based access."))
    else:
        result["checks"]["bucket_policy_status"] = {"state": "unknown", "error": error}
        findings.append(_finding("S3-POLICY-PUBLIC", "Bucket policy status could not be checked", "UNKNOWN",
                                 "MEDIUM", {"error": error}, "Grant the approved read-only permission or review this bucket manually."))

    ownership, error = _collect(s3, "get_bucket_ownership_controls", Bucket=name)
    if ownership:
        rules = ownership.get("OwnershipControls", {}).get("Rules", [])
        modes = [rule.get("ObjectOwnership") for rule in rules]
        result["checks"]["ownership"] = {"state": "collected", "modes": modes}
        acl_disabled = "BucketOwnerEnforced" in modes
    elif error == "OwnershipControlsNotFoundError":
        result["checks"]["ownership"] = {"state": "not_configured"}
        acl_disabled = False
    else:
        result["checks"]["ownership"] = {"state": "unknown", "error": error}
        acl_disabled = None

    if acl_disabled is False:
        findings.append(_finding("S3-OWNERSHIP-ACL-ENABLED", "ACLs are not disabled by Bucket owner enforced",
                                 "REVIEW", "LOW", {"ownership_modes": modes if ownership else []},
                                 "Confirm ACLs are needed; AWS recommends disabling them for most use cases."))
    elif acl_disabled is True:
        findings.append(_finding("S3-OWNERSHIP-ACL-ENABLED", "ACLs are disabled",
                                 "PASS", "INFO", {"ownership_modes": modes}, "Manage access through policies."))
    else:
        findings.append(_finding("S3-OWNERSHIP-ACL-ENABLED", "ACL mode could not be determined", "UNKNOWN",
                                 "LOW", {"error": error}, "Review Object Ownership manually."))

    acl, error = _collect(s3, "get_bucket_acl", Bucket=name)
    if acl_disabled is True:
        result["checks"]["acl"] = {"state": "not_applicable", "reason": "BucketOwnerEnforced"}
        findings.append(_finding(
            "S3-ACL-PUBLIC", "ACL review is not applicable",
            "NOT_APPLICABLE", "INFO", {"reason": "BucketOwnerEnforced"},
            "Manage access through bucket and identity policies.",
        ))
    elif acl:
        public_grants = []
        for grant in acl.get("Grants", []):
            grantee = grant.get("Grantee", {})
            uri = grantee.get("URI", "")
            if uri.endswith("/AllUsers") or uri.endswith("/AuthenticatedUsers"):
                public_grants.append({"group": uri.rsplit("/", 1)[-1], "permission": grant.get("Permission")})
        result["checks"]["acl"] = {"state": "collected", "public_grants": public_grants}
        if public_grants:
            severe = any(g["permission"] in ("WRITE", "FULL_CONTROL") for g in public_grants)
            findings.append(_finding("S3-ACL-PUBLIC", "Public or authenticated-user ACL grant found",
                                     "REVIEW", "HIGH" if severe else "MEDIUM", public_grants,
                                     "Remove unintended global-group grants and prefer policy-based access.",
                                     "Block Public Access can reject or ignore public ACL access; verify effective settings."))
        else:
            findings.append(_finding("S3-ACL-PUBLIC", "No global-group ACL grants found", "PASS", "INFO",
                                     {"public_grants": []}, "Recheck if ACLs change."))
    else:
        result["checks"]["acl"] = {"state": "unknown", "error": error}
        findings.append(_finding("S3-ACL-PUBLIC", "Bucket ACL could not be checked", "UNKNOWN", "MEDIUM",
                                 {"error": error}, "Review the ACL or grant the approved read-only permission."))

    for key, operation, rule_id, label in (
        ("encryption", "get_bucket_encryption", "S3-ENCRYPTION-DEFAULT", "Default encryption"),
        ("versioning", "get_bucket_versioning", "S3-VERSIONING", "Versioning"),
        ("logging", "get_bucket_logging", "S3-ACCESS-LOGGING", "Server access logging"),
    ):
        value, error = _collect(s3, operation, Bucket=name)
        if value is not None:
            if key == "encryption":
                configured = bool(value.get("ServerSideEncryptionConfiguration"))
            elif key == "versioning":
                configured = value.get("Status") == "Enabled"
            else:
                configured = bool(value.get("LoggingEnabled"))
            result["checks"][key] = {"state": "collected", "configured": configured, "details": value}
            findings.append(_finding(
                rule_id,
                f"{label} is configured" if configured else f"{label} is not configured",
                "PASS" if configured else "REVIEW",
                "INFO" if configured else "LOW",
                {"configured": configured, "details": value},
                f"Keep {label.lower()} enabled where it matches the workload's recovery, audit, and compliance requirements."
                if configured else
                f"Review whether {label.lower()} should be enabled for this bucket.",
                "This is a storage-hygiene signal, not evidence of public exposure; workload requirements may justify the current setting.",
            ))
        elif error in ("ServerSideEncryptionConfigurationNotFoundError",):
            result["checks"][key] = {"state": "not_configured"}
            findings.append(_finding(
                rule_id, f"{label} is not configured", "REVIEW", "LOW",
                {"error": error}, f"Review whether {label.lower()} should be enabled for this bucket.",
                "This is a storage-hygiene signal, not evidence of public exposure; workload requirements may justify the current setting.",
            ))
        else:
            result["checks"][key] = {"state": "unknown", "error": error}
            findings.append(_finding(
                rule_id, f"{label} could not be checked", "UNKNOWN", "MEDIUM",
                {"error": error}, f"Grant the approved read-only permission or review {label.lower()} manually.",
            ))

    return result


def scan(profile: str | None, expected_account: str) -> dict[str, Any]:
    if len(expected_account) != 12 or not expected_account.isdigit():
        raise ValueError("Expected account must be a 12-digit AWS account ID")
    started_at = datetime.now(timezone.utc).isoformat()
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    sts = session.client("sts")
    identity = sts.get_caller_identity()
    if identity.get("Account") != expected_account:
        raise ValueError(
            f"Refusing to scan: active credentials belong to account {identity.get('Account')}, "
            f"not expected account {expected_account}"
        )
    s3 = session.client("s3")
    s3control = session.client("s3control")

    account_bpa = None
    bpa, account_bpa_error = _collect(s3control, "get_public_access_block", AccountId=identity["Account"])
    if bpa:
        account_bpa = bpa.get("PublicAccessBlockConfiguration", {})
    bucket_names = _list_bucket_names(s3)
    buckets = [_scan_bucket(s3, name, account_bpa) for name in bucket_names]
    account_findings = []
    if account_bpa is None:
        account_findings.append(_finding(
            "S3-BPA-ACCOUNT-ALL-ENABLED", "Account Block Public Access could not be checked", "UNKNOWN", "MEDIUM",
            {"error": account_bpa_error}, "Review account-level settings or grant the approved read-only permission."))
    else:
        account_missing = [key for key in BPA_KEYS if account_bpa.get(key) is not True]
        account_findings.append(_finding(
            "S3-BPA-ACCOUNT-ALL-ENABLED", "Account Block Public Access is not fully enabled" if account_missing else "All account Block Public Access settings are enabled",
            "REVIEW" if account_missing else "PASS", "MEDIUM" if account_missing else "INFO",
            {"disabled_or_unset": account_missing, "values": account_bpa},
            "Review the intended access model and enable all four settings when public access is not required."))
    completed_at = datetime.now(timezone.utc).isoformat()
    all_findings = account_findings + [finding for bucket in buckets for finding in bucket["findings"]]
    status_counts = {status: sum(finding["status"] == status for finding in all_findings)
                     for status in ("PASS", "REVIEW", "UNKNOWN", "NOT_APPLICABLE")}
    severity_counts = {severity: sum(finding["severity"] == severity for finding in all_findings)
                       for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    return {
        "schema_version": "0.2",
        "tool": "s3-misconfiguration-checker",
        "version": "0.4.0",
        "scan_id": str(uuid4()),
        "started_at": started_at,
        "completed_at": completed_at,
        "scanned_at": completed_at,
        "account": identity["Account"],
        "account_id": identity["Account"],
        "caller_arn": identity.get("Arn"),
        "scope": {"account_id": identity["Account"], "bucket_count": len(buckets)},
        "coverage": {
            "bucket_listing": "collected",
            "status_counts": status_counts,
            "severity_counts": severity_counts,
        },
        "account_public_access_block": {"state": "collected", "values": account_bpa} if account_bpa is not None else {"state": "unknown", "error": account_bpa_error},
        "account_findings": account_findings,
        "bucket_count": len(buckets),
        "buckets": buckets,
        "resources": buckets,
        "findings": all_findings,
        "limitations": [
            "Configuration-only review; not proof of internet reachability or data access.",
            "Organization-level policies and all authorization paths may not be visible to this scan.",
            "No object contents were read and no AWS settings were changed.",
        ],
    }


def render_html_report(report: dict[str, Any]) -> str:
    """Render a self-contained, escaped HTML view of a JSON scan report."""
    findings = report.get("findings", [])
    counts = report.get("coverage", {}).get("status_counts", {})
    esc = lambda value: html.escape(str(value), quote=True)
    rows = []
    for finding in findings:
        evidence = json.dumps(finding.get("evidence", {}), ensure_ascii=False, indent=2, default=str)
        rows.append(
            "<tr>"
            f"<td><code>{esc(finding.get('rule_id', ''))}</code></td>"
            f"<td>{esc(finding.get('title', ''))}</td>"
            f"<td><span class=\"badge {esc(str(finding.get('status', 'UNKNOWN')).lower())}\">{esc(finding.get('status', 'UNKNOWN'))}</span></td>"
            f"<td>{esc(finding.get('severity', ''))}</td>"
            f"<td><details><summary>Evidence</summary><pre>{esc(evidence)}</pre></details></td>"
            f"<td>{esc(finding.get('recommendation', ''))}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="6" class="empty">No findings were produced by the collected checks.</td></tr>')
    status_cards = "".join(
        f'<div class="metric"><span>{esc(status.replace("_", " "))}</span><strong>{esc(counts.get(status, 0))}</strong></div>'
        for status in ("REVIEW", "PASS", "UNKNOWN", "NOT_APPLICABLE")
    )
    limitations = "".join(f"<li>{esc(item)}</li>" for item in report.get("limitations", []))
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'">
<title>S3 checker report - {esc(report.get('account_id', 'unknown account'))}</title>
<style>
:root{{--ink:#172b3a;--muted:#647786;--line:#dbe4e9;--blue:#167d9a;--bg:#f4f7f8;--amber:#9b5b00;--green:#176641;--red:#9d3535}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:1180px;margin:36px auto;padding:0 22px}}header,.panel,.metric{{background:#fff;border:1px solid var(--line);border-radius:14px}}
header{{padding:28px;margin-bottom:18px}}h1{{margin:0 0 8px;font-size:clamp(1.6rem,3vw,2.4rem)}}h2{{font-size:1.15rem}}.muted{{color:var(--muted)}}
.notice{{border-left:4px solid var(--blue);background:#e9f5f8;padding:12px 16px;border-radius:7px;margin-top:18px}}
.metrics{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}}.metric{{padding:16px}}.metric span,.metric strong{{display:block}}.metric span{{color:var(--muted);text-transform:uppercase;font-size:.75rem;letter-spacing:.06em}}.metric strong{{font-size:1.8rem;margin-top:4px}}
.panel{{padding:22px;margin:18px 0;overflow:hidden}}.table-wrap{{overflow:auto}}table{{border-collapse:collapse;width:100%;min-width:880px}}th,td{{padding:12px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line)}}th{{font-size:.78rem;text-transform:uppercase;color:var(--muted)}}
.badge{{display:inline-block;border-radius:99px;padding:2px 9px;font-weight:700;font-size:.78rem;background:#eef1f3}}.review{{color:var(--amber);background:#fff2d6}}.pass{{color:var(--green);background:#e3f4e9}}.unknown{{color:#6b4d9b;background:#f0eafa}}.not_applicable{{color:#506475;background:#e9eff3}}pre{{white-space:pre-wrap;max-width:440px;overflow-wrap:anywhere;background:#f4f7f8;padding:10px;border-radius:8px}}.empty{{text-align:center;color:var(--muted);padding:30px}}
footer{{color:var(--muted);font-size:.85rem;padding:14px 4px}}@media(max-width:700px){{main{{margin:16px auto;padding:0 12px}}.metrics{{grid-template-columns:repeat(2,1fr)}}header,.panel{{padding:17px}}}}
</style></head><body><main>
<header><p class="muted">S3 Exposure &amp; Data Risk Auditor · local scan report</p>
<h1>Configuration review</h1><p>Account <strong>{esc(report.get('account_id', 'unknown'))}</strong> · {esc(report.get('bucket_count', 0))} bucket(s) · tool v{esc(report.get('version', 'unknown'))}</p>
<p class="muted">Scan ID: <code>{esc(report.get('scan_id', 'not recorded'))}</code><br>Completed: {esc(report.get('completed_at', report.get('scanned_at', 'not recorded')))}</p>
<div class="notice"><strong>Interpret carefully:</strong> these are configuration signals, not proof of internet reachability or data access. This local report may contain account IDs, bucket names, and security configuration. Review and redact it before sharing.</div></header>
<section class="metrics" aria-label="Finding status totals">{status_cards}</section>
<section class="panel"><h2>Findings</h2><div class="table-wrap"><table><thead><tr><th>Rule</th><th>Observation</th><th>Status</th><th>Severity</th><th>Evidence</th><th>Suggested review</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>
<section class="panel"><h2>Limitations</h2><ul>{limitations or '<li>No limitations were included in this report.</li>'}</ul></section>
<footer>Generated locally by s3-misconfiguration-checker. No remote scripts, fonts, or services are required to view this file.</footer>
</main></body></html>'''


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only S3 configuration scan for an authorized AWS account")
    parser.add_argument("scan", nargs="?", default="scan", choices=["scan"])
    parser.add_argument("--profile", help="AWS CLI profile name; otherwise use the standard AWS credential chain")
    parser.add_argument("--expected-account", required=True, help="Approved 12-digit AWS account ID; scan stops if caller identity differs")
    parser.add_argument("--output", type=Path, default=Path("s3check-report.json"), help="Path for the JSON report")
    parser.add_argument("--html-output", type=Path, help="Optional path for a self-contained HTML view of the same report")
    args = parser.parse_args()
    try:
        report = scan(args.profile, args.expected_account)
    except Exception as exc:
        if isinstance(exc, ClientError):
            message = f"AWS request failed ({_error_code(exc)})"
        elif isinstance(exc, BotoCoreError):
            message = f"AWS client error ({type(exc).__name__})"
        else:
            message = str(exc)
        print(f"Scan failed: {message}", file=sys.stderr)
        return 2
    try:
        args.output.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"Report write failed: {exc}", file=sys.stderr)
        return 2
    if args.html_output:
        try:
            args.html_output.write_text(render_html_report(report), encoding="utf-8")
        except OSError as exc:
            print(f"HTML report write failed: {exc}", file=sys.stderr)
            return 2
    print(f"Account: {report['account_id']}  Buckets: {report['bucket_count']}")
    print(f"JSON report: {args.output.resolve()}")
    if args.html_output:
        print(f"HTML report: {args.html_output.resolve()}")
    print("Read-only configuration scan complete. Review the report and its limitations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
