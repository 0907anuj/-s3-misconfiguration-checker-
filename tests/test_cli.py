import unittest
import json
import tempfile
from unittest.mock import Mock, patch
from pathlib import Path

from s3check.cli import _list_bucket_names, _scan_bucket, render_html_report, scan, main


class Paginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self):
        return iter(self.pages)


def response(**values):
    client = Mock()
    for name, value in values.items():
        getattr(client, name).return_value = value
    return client


class CheckerTests(unittest.TestCase):
    def test_bucket_listing_uses_all_paginator_pages(self):
        s3 = Mock()
        s3.get_paginator.return_value = Paginator([
            {"Buckets": [{"Name": "first"}]},
            {"Buckets": [{"Name": "second"}]},
        ])

        self.assertEqual(_list_bucket_names(s3), ["first", "second"])
        s3.get_paginator.assert_called_once_with("list_buckets")

    def test_public_acl_and_missing_hygiene_settings_are_reviewed(self):
        s3 = response(
            get_public_access_block={"PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }},
            get_bucket_policy_status={"PolicyStatus": {"IsPublic": False}},
            get_bucket_ownership_controls={"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerPreferred"}]}},
            get_bucket_acl={"Grants": [{
                "Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                "Permission": "READ",
            }]},
            get_bucket_encryption={},
            get_bucket_versioning={},
            get_bucket_logging={},
        )

        result = _scan_bucket(s3, "example", None)
        findings = {finding["rule_id"]: finding for finding in result["findings"]}

        self.assertEqual(findings["S3-ACL-PUBLIC"]["status"], "REVIEW")
        self.assertEqual(findings["S3-ENCRYPTION-DEFAULT"]["status"], "REVIEW")
        self.assertEqual(findings["S3-VERSIONING"]["status"], "REVIEW")
        self.assertEqual(findings["S3-ACCESS-LOGGING"]["status"], "REVIEW")

    def test_bucket_owner_enforced_makes_acl_not_applicable(self):
        s3 = response(
            get_public_access_block={"PublicAccessBlockConfiguration": {}},
            get_bucket_policy_status={"PolicyStatus": {"IsPublic": False}},
            get_bucket_ownership_controls={"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}},
            get_bucket_acl={"Grants": [{"Permission": "FULL_CONTROL"}]},
            get_bucket_encryption={"ServerSideEncryptionConfiguration": {"Rules": []}},
            get_bucket_versioning={"Status": "Enabled"},
            get_bucket_logging={"LoggingEnabled": {"TargetBucket": "logs"}},
        )

        result = _scan_bucket(s3, "example", None)
        self.assertEqual(result["checks"]["acl"]["state"], "not_applicable")
        self.assertEqual(
            next(f for f in result["findings"] if f["rule_id"] == "S3-ACL-PUBLIC")["status"],
            "NOT_APPLICABLE",
        )

    def test_scan_enforces_account_before_s3_clients(self):
        sts = Mock()
        sts.get_caller_identity.return_value = {"Account": "000000000000", "Arn": "arn:aws:iam::000000000000:user/test"}
        session = Mock()
        session.client.return_value = sts

        with patch("s3check.cli.boto3.Session", return_value=session):
            with self.assertRaisesRegex(ValueError, "not expected account"):
                scan(None, "123456789012")

        self.assertEqual(session.client.call_count, 1)
        session.client.assert_called_once_with("sts")

    def test_scan_report_contains_summary_and_flattened_findings(self):
        sts = response(get_caller_identity={"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:role/test"})
        s3control = response(get_public_access_block={"PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }})
        s3 = Mock()
        s3.get_paginator.return_value = Paginator([{"Buckets": []}])
        session = Mock()
        session.client.side_effect = lambda name: {"sts": sts, "s3": s3, "s3control": s3control}[name]

        with patch("s3check.cli.boto3.Session", return_value=session):
            report = scan(None, "123456789012")

        self.assertEqual(report["schema_version"], "0.2")
        self.assertIn("scan_id", report)
        self.assertEqual(report["bucket_count"], 0)
        self.assertEqual(report["findings"], report["account_findings"])
        self.assertEqual(report["coverage"]["status_counts"]["PASS"], 1)

    def test_html_report_escapes_untrusted_values(self):
        report = {
            "account_id": '<img src=x onerror="alert(1)">',
            "bucket_count": 1,
            "version": "0.4.0",
            "scan_id": "example",
            "completed_at": "now",
            "coverage": {"status_counts": {"REVIEW": 1}},
            "findings": [{
                "rule_id": "S3-TEST",
                "title": "<script>alert('title')</script>",
                "status": "REVIEW",
                "severity": "HIGH",
                "evidence": {"value": "<svg onload=alert(1)>"},
                "recommendation": "Review & restrict",
            }],
            "limitations": ["<iframe src=evil></iframe>"],
        }

        rendered = render_html_report(report)

        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;", rendered)
        self.assertIn("&lt;svg onload=alert(1)&gt;", rendered)
        self.assertNotIn("<script>alert", rendered)
        self.assertNotIn("<iframe", rendered)
        self.assertIn("default-src 'none'", rendered)

    def test_cli_writes_json_and_optional_html_from_same_scan(self):
        report = {
            "account_id": "123456789012",
            "bucket_count": 0,
            "findings": [],
            "coverage": {"status_counts": {}},
            "limitations": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            json_path = Path(directory) / "report.json"
            html_path = Path(directory) / "report.html"
            with patch("s3check.cli.scan", return_value=report), patch(
                "sys.argv", ["s3check", "scan", "--expected-account", "123456789012",
                             "--output", str(json_path), "--html-output", str(html_path)]
            ):
                self.assertEqual(main(), 0)

            self.assertEqual(json.loads(json_path.read_text(encoding="utf-8")), report)
            self.assertIn("<!doctype html>", html_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
