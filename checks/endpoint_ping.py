#!/usr/bin/env python3
"""Send an HMAC-signed POST and classify the observed response."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sys
import time
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

try:
    from checks.common import build_parser, emit, main_error, parse_args, result
except ModuleNotFoundError:
    from common import build_parser, emit, main_error, parse_args, result

MAX_BODY_BYTES = 1024 * 1024
SIGNATURE_RE = re.compile(r"^[A-Za-z0-9-]+$")
RESERVED_HEADERS = {"host", "content-length", "content-type", "transfer-encoding",
                    "connection", "trailer", "te", "upgrade", "expect", "proxy-connection"}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


NO_REDIRECT_OPENER = build_opener(NoRedirect)


def validate_url(url: str) -> tuple[bool, str]:
    if not url.isascii():
        return False, "url must be ASCII; encode hostnames with IDNA and paths with percent encoding"
    if any(ord(char) <= 32 or ord(char) == 127 for char in url):
        return False, "url must not contain whitespace or control characters"
    try:
        parsed = urlsplit(url)
        port = parsed.port
        if port == 0 or parsed.netloc.endswith(":"):
            return False, "url port must be between 1 and 65535"
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False, "url must be an http(s) URL with a host"
        if parsed.username is not None or parsed.password is not None:
            return False, "credentials in URLs are not allowed"
        return True, "url accepted"
    except ValueError:
        return False, "url is malformed"


def read_response(response) -> bytes:
    expected = getattr(response, "length", None)
    body = response.read(MAX_BODY_BYTES + 1)
    if expected is not None and len(body) < min(expected, MAX_BODY_BYTES + 1):
        raise HTTPException("response body ended before Content-Length")
    return body


def send_once(url: str, header: str, secret: str, body: bytes, timeout: float) -> dict:
    signature = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    request = Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        header: f"sha256={signature}",
    })
    started = time.monotonic()
    status = None
    try:
        with NO_REDIRECT_OPENER.open(request, timeout=timeout) as response:
            status = response.status
            response_body = read_response(response)
    except HTTPError as exc:
        status = exc.code
        try:
            response_body = read_response(exc.fp)
        except (TimeoutError, URLError, OSError, HTTPException):
            elapsed = round((time.monotonic() - started) * 1000, 2)
            return {"status": "FAIL", "evidence": {"reason": "response_read_failed", "http_status": status, "elapsed_ms": elapsed}}
        finally:
            exc.close()
    except (TimeoutError, URLError, OSError, HTTPException) as exc:
        elapsed = round((time.monotonic() - started) * 1000, 2)
        return {"status": "UNKNOWN", "evidence": {
            "reason": "timeout" if isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError) else "connection_failed",
            "elapsed_ms": elapsed,
            "http_status": status,
        }}
    elapsed = round((time.monotonic() - started) * 1000, 2)
    if len(response_body) > MAX_BODY_BYTES:
        response_body = response_body[:MAX_BODY_BYTES]
        oversized = True
    else:
        oversized = False
    if status < 200 or status >= 300:
        state = "FAIL"
    elif not response_body:
        state = "UNKNOWN"
    elif oversized:
        state = "UNKNOWN"
    else:
        state = "PASS"
    return {"status": state, "evidence": {
        "http_status": status,
        "response_sha256": hashlib.sha256(response_body).hexdigest(),
        "response_bytes": len(response_body),
        "response_truncated": oversized,
        "elapsed_ms": elapsed,
    }}


def run(url: str, secret_env: str, body_path: str, header: str, repeat: int, timeout: float) -> list[dict]:
    valid, reason = validate_url(url)
    if not valid:
        raise ValueError(reason)
    if not SIGNATURE_RE.fullmatch(header):
        raise ValueError("invalid HTTP header name")
    if header.casefold() in RESERVED_HEADERS:
        raise ValueError("signature header must not replace HTTP transport or content headers")
    if not secret_env or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", secret_env):
        raise ValueError("--secret-env must be an environment variable name")
    if not 1 <= repeat <= 20:
        raise ValueError("--repeat must be between 1 and 20")
    if not 0.1 <= timeout <= 60:
        raise ValueError("--timeout must be between 0.1 and 60 seconds")
    secret = os.environ.get(secret_env)
    if not secret:
        return [result("endpoint_ping", "UNKNOWN", {"secret_env": secret_env, "secret_state": "missing_or_empty"})]
    try:
        with Path(body_path).open("rb") as stream:
            body = stream.read(MAX_BODY_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"cannot read body file ({type(exc).__name__})") from None
    if not body or len(body) > MAX_BODY_BYTES:
        raise ValueError("body must contain 1 to 1048576 bytes")
    def reject_constant(_value):
        raise ValueError("non-finite JSON number")

    try:
        json.loads(body.decode("utf-8-sig"), parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise ValueError("body must be valid UTF-8 JSON without non-finite numbers or excessive nesting") from None
    results = []
    for attempt in range(1, repeat + 1):
        observed = send_once(url, header, secret, body, timeout)
        evidence = {"url": url, "secret_env": secret_env, "secret_state": "present",
                    "request_body_sha256": hashlib.sha256(body).hexdigest(),
                    "attempt": attempt, "repeat": repeat, **observed["evidence"]}
        results.append(result(f"endpoint_ping:{attempt}", observed["status"], evidence))
    hashes = [item["evidence"].get("response_sha256") for item in results]
    has_fail = any(item["status"] == "FAIL" for item in results)
    successful = all(item["status"] == "PASS" for item in results)
    hashes_stable = len(set(hashes)) == 1 and None not in hashes
    stable = successful and hashes_stable
    repeat_status = "FAIL" if has_fail else "PASS" if stable else "UNKNOWN"
    if successful and not hashes_stable:
        repeat_status = "UNKNOWN"
        for item in results:
            if item["status"] == "PASS":
                item["status"] = "UNKNOWN"
    elif any(item["status"] == "FAIL" for item in results):
        repeat_status = "FAIL"
    aggregate_hash = hashes[0] if hashes and all(item == hashes[0] for item in hashes) else None
    results.insert(0, result("endpoint_ping", repeat_status, {
        "requests": repeat,
        "response_hash_stable": stable,
        "response_sha256": aggregate_hash,
        "http_status": results[0]["evidence"].get("http_status"),
        "elapsed_ms_total": round(sum(item["evidence"].get("elapsed_ms", 0) for item in results), 2),
        "hint": "Compare downstream event count with repeat count to detect duplicate processing" if repeat > 1 else "Single request; repeat to assess duplicate handling",
    }))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = build_parser(__doc__)
    parser.add_argument("--url", required=True)
    parser.add_argument("--secret-env", required=True)
    parser.add_argument("--body", required=True)
    parser.add_argument("--header", default="X-Hub-Signature-256")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--json", action="store_true")
    args, error_code = parse_args(parser, argv)
    if error_code is not None:
        return error_code
    try:
        checks = run(args.url, args.secret_env, args.body, args.header, args.repeat, args.timeout)
    except (OSError, ValueError) as exc:
        return main_error(str(exc), args.json)
    return emit(checks, args.json)


if __name__ == "__main__":
    sys.exit(main())
