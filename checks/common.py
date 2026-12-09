"""Shared three-state CLI result protocol for the check scripts."""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

STATUSES = {"PASS", "FAIL", "UNKNOWN"}
SECRET_TEXT = re.compile(r"(?i)(bearer\s+|(?:token|secret|password|api_key)[=: ]+)([^\s,;]+)")


class ArgumentParseError(ValueError):
    pass


class CheckArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        raise ArgumentParseError(message)


def safe_url(value: str) -> str:
    """Remove query, fragment and userinfo before writing a URL to evidence."""
    try:
        parsed = urlsplit(value)
        host = parsed.hostname or ""
        port = f":{parsed.port}" if parsed.port is not None else ""
        path = parsed.path
        # Never print webhook paths, query values or userinfo; the host identifies the service.
        return f"{parsed.scheme}://{host}{port}/…" if path else f"{parsed.scheme}://{host}{port}"
    except (ValueError, AttributeError):
        return "[invalid URL]"


def sanitize_value(value, key: str = ""):
    normalized = key.casefold()
    compact = re.sub(r"[^a-z0-9]", "", normalized)
    if compact in {"signature", "authorization", "credential", "credentialid", "cookie", "secretvalue", "tokenvalue", "passwordvalue"}:
        return "[redacted]"
    if compact in {"secret", "token", "password", "apikey", "privatekey", "value"} or compact.endswith(("secret", "token", "password", "apikey", "privatekey")):
        text = str(value)
        return text[:4] + "***" if len(text) > 4 else "***"
    if normalized in {"url", "endpoint"} and isinstance(value, str):
        return safe_url(value)
    if isinstance(value, dict):
        return {str(k): sanitize_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_value(item, key) for item in value]
    if isinstance(value, str):
        return SECRET_TEXT.sub(lambda m: m[1] + (m[2][:4] + "***" if len(m[2]) > 4 else "***"), value)
    return value


def result(check: str, status: str, evidence: dict) -> dict:
    if status not in STATUSES:
        raise ValueError("Invalid check status")
    safe = sanitize_value(evidence)
    return {"check": str(check), "status": status, "evidence": safe}


def exit_code(results: list[dict]) -> int:
    statuses = [item.get("status") for item in results]
    if any(status == "FAIL" for status in statuses):
        return 1
    if any(status == "UNKNOWN" for status in statuses):
        return 2
    return 0


def emit(results: list[dict], as_json: bool) -> int:
    code = exit_code(results)
    if as_json:
        print(json.dumps({"checks": results, "exit_code": code}, ensure_ascii=True, indent=2))
    else:
        for item in results:
            print(f"{item['check']}: {item['status']}")
            for key, value in item["evidence"].items():
                print(f"  {key}: {value}")
        print(f"Exit code: {code}")
    return code


def parse_args(parser: argparse.ArgumentParser, argv: list[str] | None):
    try:
        return parser.parse_args(argv), None
    except ArgumentParseError as exc:
        args = list(sys.argv[1:] if argv is None else argv)
        return None, main_error("Invalid command-line arguments; see --help (supplied values omitted)", "--json" in args)


def valid_artifact(artifact: dict) -> tuple[bool, str]:
    required = {"name", "target", "rules_version", "last_updated", "nodes", "risks", "removed",
                "behaviour_notes", "credentials", "suspicious", "unknown", "summary", "status", "exit_code"}
    if not isinstance(artifact, dict) or not required.issubset(artifact):
        return False, "artifact report schema is incomplete"
    for key in ("name", "target", "rules_version", "last_updated"):
        if not isinstance(artifact.get(key), str):
            return False, f"artifact {key} must be a string"
    if not isinstance(artifact.get("status"), str) or artifact["status"] not in {"CLEAN", "REVIEW", "BLOCK"}:
        return False, "artifact report status is invalid"
    if type(artifact.get("exit_code")) is not int or artifact["exit_code"] not in {0, 1}:
        return False, "artifact exit_code is invalid"
    array_keys = ("nodes", "risks", "removed", "behaviour_notes", "credentials", "suspicious", "unknown")
    if any(not isinstance(artifact.get(key), list) for key in array_keys):
        return False, "artifact report arrays have invalid types"
    if any(not isinstance(item, dict) for key in array_keys for item in artifact[key]):
        return False, "artifact report arrays must contain objects"
    if not artifact["nodes"]:
        return False, "artifact report contains no checked nodes"
    for node in artifact["nodes"]:
        if (not isinstance(node.get("name"), str) or not node["name"].strip()
                or not isinstance(node.get("type"), str) or not node["type"].strip()
                or type(node.get("community")) is not bool or type(node.get("covered")) is not bool):
            return False, "artifact node detail is invalid"
        version = node.get("typeVersion")
        numeric = (type(version) is int and version > 0) or (type(version) is float and math.isfinite(version) and version > 0)
        dotted = isinstance(version, str) and re.fullmatch(r"\d+(?:\.\d+)*", version, re.ASCII) and any(c in "123456789" for c in version)
        if not (numeric or dotted):
            return False, "artifact node version is invalid"
        expected_community = not node["type"].startswith(("n8n-nodes-base.", "@n8n/"))
        if node["community"] != expected_community:
            return False, "artifact community classification does not match node type"
    expected_unknown = [node for node in artifact["nodes"] if not node["covered"]]
    if artifact["unknown"] != expected_unknown:
        return False, "artifact unknown-node details do not match node coverage flags"
    summary = artifact.get("summary")
    summary_keys = {"nodes", "risky", "removed", "credential_refs"}
    if not isinstance(summary, dict) or not summary_keys.issubset(summary):
        return False, "artifact summary must contain nodes, risky, removed and credential_refs"
    if any(type(summary[key]) is not int or summary[key] < 0 for key in summary_keys):
        return False, "artifact summary counts must be non-negative integers"
    issue_keys = ("risks", "removed", "behaviour_notes", "suspicious", "unknown")
    if (summary["nodes"] != len(artifact["nodes"]) or summary["removed"] != len(artifact["removed"])
            or summary["credential_refs"] != len(artifact["credentials"]) or summary["risky"] > summary["nodes"]
            or summary["risky"] < max(len(artifact["risks"]), len(artifact["removed"]), len(artifact["unknown"]))
            or bool(summary["risky"]) != any(artifact[key] for key in issue_keys)):
        return False, "artifact summary counts do not match detail lists"
    expected_status = "BLOCK" if summary["removed"] else "REVIEW" if summary["risky"] else "CLEAN"
    expected_exit = int(expected_status != "CLEAN")
    if artifact["status"] != expected_status or artifact["exit_code"] != expected_exit:
        return False, "artifact status and exit_code do not match summary counts"
    return True, "artifact schema recognized"


def read_json(path: str | Path) -> dict:
    def reject_constant(_value):
        raise ValueError("Report must use finite JSON numbers")
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(10 * 1024 * 1024 + 1)
        if len(raw) > 10 * 1024 * 1024:
            raise ValueError("Report exceeds 10 MiB")
        value = json.loads(raw.decode("utf-8-sig"), parse_constant=reject_constant)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Report input could not be read as a JSON object ({type(exc).__name__})") from None
    if not isinstance(value, dict):
        raise ValueError("JSON root must be an object")
    return value


def main_error(message: str, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"checks": [result("arguments", "UNKNOWN", {"reason": message})], "exit_code": 3}, indent=2))
    else:
        print(message, file=sys.stderr)
    return 3


def build_parser(description: str) -> argparse.ArgumentParser:
    return CheckArgumentParser(description=description)
