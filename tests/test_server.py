import os
import unittest
import asyncio
from unittest.mock import patch

import httpx
from fastapi import HTTPException

from s3check import server


class LocalApiTests(unittest.TestCase):
    def request(self, method, path, **kwargs):
        async def send():
            transport = httpx.ASGITransport(app=server.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                return await client.request(method, path, **kwargs)
        return asyncio.run(send())

    def test_http_scan_requires_local_token(self):
        response = self.request("POST", "/scan", json={"expected_account": "123456789012"})
        self.assertEqual(response.status_code, 401)

    def test_http_scan_rejects_invalid_account_before_aws_call(self):
        with patch("s3check.server.scan") as scan:
            response = self.request(
                "POST",
                "/scan", json={"expected_account": "not-an-account"}, headers={"X-SEDA-Token": server.TOKEN}
            )
        self.assertEqual(response.status_code, 422)
        scan.assert_not_called()

    def test_http_scan_returns_mocked_report_after_authentication(self):
        report = {"account_id": "123456789012", "bucket_count": 2}
        with patch("s3check.server.scan", return_value=report) as scan:
            response = self.request(
                "POST",
                "/scan",
                json={"expected_account": "123456789012"},
                headers={"X-SEDA-Token": server.TOKEN, "Origin": "http://localhost:8000"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), report)
        self.assertEqual(response.headers["access-control-allow-origin"], "http://localhost:8000")
        self.assertEqual(response.headers["cache-control"], "no-store")
        scan.assert_called_once_with(None, "123456789012")

    def test_disallowed_origin_does_not_receive_cors_access(self):
        response = self.request(
            "OPTIONS",
            "/scan",
            headers={
                "Origin": "https://attacker.invalid",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,x-seda-token",
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("access-control-allow-origin", response.headers)

    def test_rejects_invalid_expected_account(self):
        for value in ("123", "12345678901x", "1234567890123"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                server.ScanRequest(expected_account=value)

    def test_authentication_uses_constant_time_token_comparison(self):
        with self.assertRaises(HTTPException) as denied:
            server._authorize("wrong-token")
        self.assertEqual(denied.exception.status_code, 401)
        self.assertIsNone(server._authorize(server.TOKEN))

    def test_scan_uses_local_profile_and_expected_account(self):
        expected_report = {"account_id": "123456789012", "bucket_count": 0}
        with patch.dict(os.environ, {"SEDA_AWS_PROFILE": "approved-readonly"}), patch(
            "s3check.server.scan", return_value=expected_report
        ) as scan:
            self.assertEqual(server.run_scan(server.ScanRequest(expected_account="123456789012")), expected_report)
        scan.assert_called_once_with("approved-readonly", "123456789012")

    def test_scan_does_not_accept_a_profile_from_the_request(self):
        expected_report = {"account_id": "123456789012"}
        with patch.dict(os.environ, {}, clear=True), patch(
            "s3check.server.scan", return_value=expected_report
        ) as scan:
            server.run_scan(server.ScanRequest(expected_account="123456789012"))
        scan.assert_called_once_with(None, "123456789012")

    def test_only_one_concurrent_scan_is_allowed(self):
        server._scan_lock.acquire()
        try:
            with self.assertRaises(HTTPException) as denied:
                server.run_scan(server.ScanRequest(expected_account="123456789012"))
            self.assertEqual(denied.exception.status_code, 429)
        finally:
            server._scan_lock.release()

    def test_wildcard_cors_origin_is_rejected(self):
        with patch.dict(os.environ, {"SEDA_ALLOWED_ORIGINS": "*"}), self.assertRaises(RuntimeError):
            server._allowed_origins()

    def test_non_https_remote_origins_and_paths_are_rejected(self):
        for origin in ("http://example.com", "https://example.com/path"):
            with self.subTest(origin=origin), patch.dict(os.environ, {"SEDA_ALLOWED_ORIGINS": origin}), self.assertRaises(RuntimeError):
                server._allowed_origins()


if __name__ == "__main__":
    unittest.main()
