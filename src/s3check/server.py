"""Loopback-only API for running an authorized scan with local AWS credentials."""

from __future__ import annotations

import argparse
import os
import re
import secrets
import threading
from typing import Any
from urllib.parse import urlsplit

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from s3check.cli import scan

HOST = "127.0.0.1"
PORT = 8765
TOKEN = secrets.token_urlsafe(32)
_scan_lock = threading.Lock()


class ScanRequest(BaseModel):
    expected_account: str = Field(pattern=r"^\d{12}$")


def _allowed_origins() -> list[str]:
    raw = os.environ.get("SEDA_ALLOWED_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000")
    origins = [item.strip().rstrip("/") for item in raw.split(",") if item.strip()]
    if not origins or "*" in origins:
        raise RuntimeError("SEDA_ALLOWED_ORIGINS must contain explicit website origins; wildcards are unsafe")
    for origin in origins:
        parsed = urlsplit(origin)
        loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if (parsed.scheme not in {"http", "https"} or not parsed.netloc
                or parsed.path or parsed.query or parsed.fragment or parsed.username or parsed.password
                or (parsed.scheme != "https" and not loopback)):
            raise RuntimeError("Each allowed origin must be HTTPS, or HTTP on localhost, with no path")
    return origins


app = FastAPI(title="SEDA local scanner", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-SEDA-Token"],
)


@app.middleware("http")
async def secure_response_headers(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _authorize(x_seda_token: str | None = Header(default=None)) -> None:
    if not x_seda_token or not secrets.compare_digest(x_seda_token, TOKEN):
        raise HTTPException(status_code=401, detail="Enter the local access token shown by the backend.")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ready", "mode": "local-read-only"}


@app.post("/scan", dependencies=[Depends(_authorize)])
def run_scan(request: ScanRequest) -> dict[str, Any]:
    if not _scan_lock.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="A scan is already running on this computer.")
    try:
        profile = os.environ.get("SEDA_AWS_PROFILE") or None
        try:
            return scan(profile, request.expected_account)
        except Exception as exc:
            # Do not send SDK exception text or credentials/account details to the website.
            from botocore.exceptions import ClientError

            if isinstance(exc, ClientError):
                code = exc.response.get("Error", {}).get("Code", "AWS request failed")
                detail = f"AWS request failed ({re.sub(r'[^A-Za-z0-9_-]', '', code)[:48]}). Check the local profile's read permissions."
            else:
                detail = "Scan failed or the active AWS account did not match. Check the backend terminal and your profile."
            raise HTTPException(status_code=400, detail=detail) from None
    finally:
        _scan_lock.release()


def main() -> None:
    parser = argparse.ArgumentParser(description="Start SEDA's loopback-only local scan API")
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be between 1024 and 65535")
    print("SEDA local scanner is bound to 127.0.0.1 only.")
    print(f"Website origins allowed: {', '.join(_allowed_origins())}")
    print(f"Local access token (paste into the website; do not share): {TOKEN}")
    print("AWS credentials are read from the local AWS CLI profile/default chain and are never sent to the website.")
    uvicorn.run(app, host=HOST, port=args.port, log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
