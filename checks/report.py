#!/usr/bin/env python3
"""Merge artifact, runtime and external JSON reports into Markdown."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

try:
    from checks.common import build_parser, exit_code, main_error, parse_args, read_json, result, sanitize_value, valid_artifact
except ModuleNotFoundError:
    from common import build_parser, exit_code, main_error, parse_args, read_json, result, sanitize_value, valid_artifact

SECTION_TITLES = (("artifact", "Artifact"), ("runtime", "Runtime"), ("external", "External"))
FIXED_DISCLAIMER = "This report covers the three layers listed above. It does not guarantee runtime behaviour beyond the checks performed."
MARKDOWN_META = re.compile(r"([\\`*_{}\[\]<>()#+.!|])")


def safe_value(value, key: str = "") -> str:
    text = str(sanitize_value(value, key)).replace("\r", " ").replace("\n", " ")
    return MARKDOWN_META.sub(r"\\\1", text)


def collect(data: dict, layer: str) -> list[dict]:
    if not isinstance(data, dict):
        return [result(f"{layer}:report", "UNKNOWN", {"reason": "report must be an object"})]
    if layer == "artifact":
        valid, reason = valid_artifact(data)
        if not valid:
            return [result("artifact_report", "UNKNOWN", {"reason": reason})]
        findings = []
        groups = (("risks", "UNKNOWN"), ("removed", "FAIL"), ("behaviour_notes", "UNKNOWN"),
                  ("suspicious", "UNKNOWN"), ("unknown", "UNKNOWN"))
        for key, status in groups:
            for index, item in enumerate(data.get(key, []), 1):
                if not isinstance(item, dict):
                    findings.append(result(f"artifact:{key}:{index}", "UNKNOWN", {"reason": "invalid artifact item"}))
                    continue
                name = item.get("name", item.get("node", f"{key} {index}"))
                evidence = {k: v for k, v in item.items() if k not in {"credentials", "secret", "token", "password"}}
                findings.append(result(f"artifact:{key}:{name}", status, evidence))
        summary = data.get("summary", {})
        if (summary.get("nodes") != len(data["nodes"])
                or summary.get("removed") != len(data["removed"])
                or summary.get("credential_refs") != len(data["credentials"])):
            findings.append(result("artifact:summary_integrity", "UNKNOWN", {"reason": "artifact summary counts do not match detail lists"}))
        if not data["nodes"]:
            findings.append(result("artifact:node_evidence", "UNKNOWN", {"reason": "artifact report contains no checked nodes"}))
        issue_lists = ("risks", "removed", "behaviour_notes", "suspicious", "unknown")
        if data["status"] == "CLEAN" and any(data.get(key) for key in issue_lists):
            findings.append(result("artifact:status_integrity", "UNKNOWN", {"reason": "artifact is labeled CLEAN but contains review findings"}))
        if data["status"] == "BLOCK" and not data.get("removed"):
            findings.append(result("artifact:block", "UNKNOWN", {"reason": "artifact summary is BLOCK but removed-node evidence is missing"}))
        if data["status"] == "REVIEW" and not findings:
            findings.append(result("artifact:review", "UNKNOWN", {"reason": "artifact summary requires review but has no finding details"}))
        if data.get("unknown"):
            findings.append(result("artifact:coverage", "UNKNOWN", {"reason": "one or more node types or versions are outside verified rules"}))
        if data.get("credentials"):
            findings.append(result("artifact:sharing", "UNKNOWN", {"credential_refs": len(data["credentials"]), "reason": "review or mask credential references before sharing"}))
        if not findings:
            findings.append(result("artifact:covered_nodes", "PASS", {
                "nodes": len(data["nodes"]), "target": data["target"], "rules_version": data["rules_version"],
                "status": data["status"], "note": "PASS applies only to the listed checks; it does not guarantee execution",
            }))
        return findings
    checks = data.get("checks")
    if not isinstance(checks, list):
        return [result(f"{layer}:report", "UNKNOWN", {"reason": "checks must be a list"})]
    output = []
    for index, item in enumerate(checks, 1):
        if (not isinstance(item, dict) or not isinstance(item.get("check"), str) or not item["check"].strip()
                or not isinstance(item.get("status"), str) or item["status"] not in {"PASS", "FAIL", "UNKNOWN"}
                or not isinstance(item.get("evidence"), dict)):
            output.append(result(f"{layer}:check:{index}", "UNKNOWN", {"reason": "invalid check schema"}))
            continue
        evidence = {k: v for k, v in item["evidence"].items() if k.casefold() not in {"secret", "token", "password", "signature"}}
        output.append(result(f"{layer}:{item['check']}", item["status"], evidence))
    if not output:
        output.append(result(f"{layer}:checks", "UNKNOWN", {"reason": "no checks were supplied"}))
    if "exit_code" in data:
        advertised = data["exit_code"]
        if type(advertised) is not int or advertised not in {0, 1, 2, 3}:
            output.append(result(f"{layer}:exit_code", "UNKNOWN", {"reason": "invalid report exit_code"}))
        elif advertised == 3 or advertised != exit_code(output):
            output.append(result(f"{layer}:exit_code", "UNKNOWN", {
                "advertised_exit_code": advertised,
                "checks_exit_code": exit_code(output),
                "reason": "report exit_code indicates an input error or conflicts with check statuses",
            }))
    return output


def summarize(checks: list[dict], lang: str = "en") -> str:
    statuses = [item["status"] for item in checks]
    if "UNKNOWN" in statuses:
        if lang == "zh":
            return f"有 {statuses.count('UNKNOWN')} 项检查结果未确定。" + (" 同时发现失败项。" if "FAIL" in statuses else "")
        return f"{statuses.count('UNKNOWN')} checks unresolved." + (" Issues were also found." if "FAIL" in statuses else "")
    if "FAIL" in statuses:
        return "三层检查发现失败项。" if lang == "zh" else "Issues found in the three layers."
    return "三层检查未发现问题。" if lang == "zh" else "No issues found in the three layers."


def render(artifact: dict, runtime: dict, external: dict, lang: str = "en") -> tuple[str, list[dict]]:
    inputs = {"artifact": artifact, "runtime": runtime, "external": external}
    all_checks = []
    sections = {}
    language = lang if lang == "zh" else "en"
    titles = (("artifact", "制品层（Artifact）"), ("runtime", "运行层（Runtime）"), ("external", "外部层（External）")) if language == "zh" else SECTION_TITLES
    for layer, _title in titles:
        section = collect(inputs[layer], layer)
        sections[layer] = section
        all_checks.extend(section)
    lines = [summarize(all_checks, language), ""]
    for layer, title in titles:
        lines.extend([f"## {title}", "", "| Check | Result | Evidence |", "| --- | --- | --- |"])
        for item in sections[layer]:
            evidence = "; ".join(f"{safe_value(k)}: {safe_value(v, k)}" for k, v in item["evidence"].items()) or "(none)"
            lines.append(f"| {safe_value(item['check'])} | {item['status']} | {evidence} |")
        lines.append("")
    lines.append(FIXED_DISCLAIMER)
    markdown = "\n".join(lines)
    # Evidence is input data; it must not trigger assertions on summary wording.
    return markdown, all_checks


def main(argv: list[str] | None = None) -> int:
    parser = build_parser(__doc__)
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--external", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--lang", choices=("en", "zh"), default="en")
    parser.add_argument("--json", action="store_true", help="write unified report data to stdout")
    args, error_code = parse_args(parser, argv)
    if error_code is not None:
        return error_code
    try:
        artifact, runtime, external = (read_json(args.artifact), read_json(args.runtime), read_json(args.external))
        markdown, checks = render(artifact, runtime, external, args.lang)
        Path(args.out).write_text(markdown, encoding="utf-8")
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        return main_error(f"Report processing failed ({type(exc).__name__}); check input files and output path", args.json)
    code = exit_code(checks)
    if args.json:
        print(json.dumps({"checks": checks, "summary": summarize(checks, args.lang), "exit_code": code}, ensure_ascii=True, indent=2))
    else:
        print(f"Wrote report: {args.out}")
        print(summarize(checks, args.lang))
    return code


if __name__ == "__main__":
    sys.exit(main())
