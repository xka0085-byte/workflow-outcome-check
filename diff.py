#!/usr/bin/env python3
"""Offline n8n export checks; rule coverage does not prove execution readiness."""
import argparse
import json
import math
import re
import sys
from decimal import Decimal
from pathlib import Path

RULES_PATH = Path(__file__).with_name("rules.json")
MAX_BYTES, MAX_NODES, MAX_WORKFLOWS = 5 * 1024 * 1024, 1000, 50
FLAGS = ("continueOnFail", "retryOnFail", "alwaysOutputData")
JS_SPACE = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"


def _entries(value):
    """Match Object.entries: array-index keys first, then insertion order."""
    indices = sorted((key for key in value if re.fullmatch(r"0|[1-9][0-9]{0,9}", key)
                      and int(key) < 4294967295), key=int)
    index_keys = set(indices)
    return [(key, value[key]) for key in indices + [key for key in value if key not in index_keys]]


def version_tuple(value):
    """Compare positive dotted versions, ignoring trailing zero components."""
    if type(value) in (int, float):
        if value <= 0 or (isinstance(value, float) and not math.isfinite(value)):
            raise ValueError("typeVersion must be a positive number or dotted version string")
        value = format(Decimal(str(value)), "f")
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", value):
        raise ValueError("typeVersion must be a positive number or dotted version string")
    parts = [part.lstrip("0") or "0" for part in value.split(".")]
    while parts and parts[-1] == "0":
        parts.pop()
    if not parts:
        raise ValueError("typeVersion must be a positive number or dotted version string")
    return tuple((len(part), part) for part in parts)


def compare_versions(left, right):
    a, b = version_tuple(left), version_tuple(right)
    return (a > b) - (a < b)


def _number(value):
    return type(value) in (int, float) and (type(value) is int or math.isfinite(value))


def _validate(workflows):
    if not workflows:
        raise ValueError("Export has no workflows to check")
    if len(workflows) > MAX_WORKFLOWS:
        raise ValueError("Export exceeds the limit of 50 workflows")
    total = 0
    for wi, workflow in enumerate(workflows):
        where = f"Workflow {wi + 1}"
        if not isinstance(workflow, dict) or not isinstance(workflow.get("nodes"), list):
            raise ValueError(f"{where}: not an n8n workflow export: 'nodes' must be a list")
        if "name" in workflow and not isinstance(workflow["name"], str):
            raise ValueError(f"{where}: name must be a string")
        if not workflow["nodes"]:
            raise ValueError(f"{where}: no nodes to check")
        total += len(workflow["nodes"])
        if total > MAX_NODES:
            raise ValueError("Export exceeds the limit of 1000 total nodes")
        for ni, node in enumerate(workflow["nodes"]):
            loc = f"{where}, node {ni + 1}"
            if not isinstance(node, dict):
                raise ValueError(f"{loc}: node must be an object")
            for field in ("name", "type"):
                if not isinstance(node.get(field), str) or not node[field].strip(JS_SPACE):
                    raise ValueError(f"{loc}: {field} must be a non-empty string")
            try:
                version_tuple(node.get("typeVersion"))
            except ValueError as exc:
                raise ValueError(f"{loc}: {exc}") from None
            for field in ("parameters", "credentials"):
                if field in node and not isinstance(node[field], dict):
                    raise ValueError(f"{loc}: {field} must be an object")
            for credential_type, credential in _entries(node.get("credentials", {})):
                if not isinstance(credential, dict):
                    raise ValueError(f"{loc}: credential {credential_type} must be an object")
                for field in ("name", "id"):
                    if field in credential and not (isinstance(credential[field], str) or _number(credential[field])):
                        raise ValueError(f"{loc}: credential {credential_type}.{field} must be a string or number")
            for settings in (node, node.get("parameters", {})):
                for flag in FLAGS:
                    if flag in settings and type(settings[flag]) is not bool:
                        raise ValueError(f"{loc}: {flag} must be a boolean")
    return workflows


def _reject_constant(_):
    raise ValueError("not an n8n workflow export: invalid JSON")


def _decode(text):
    if not isinstance(text, str):
        raise ValueError("Workflow input must be text")
    # TextEncoder replaces isolated UTF-16 surrogates with U+FFFD in the browser.
    normalized = text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    if len(normalized.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Export is over 5 MB (5242880 UTF-8 bytes)")
    try:
        return json.loads(text.lstrip("\ufeff"), parse_constant=_reject_constant,
                          parse_int=lambda value: int(value) if len(value.lstrip("-")) <= 15 else float(value))
    except (ValueError, RecursionError):
        raise ValueError("not an n8n workflow export: invalid JSON") from None


def parse_workflows(text):
    data = _decode(text)
    if isinstance(data, dict) and "workflows" in data:
        if not isinstance(data["workflows"], list):
            raise ValueError("'workflows' must be a list")
        data = data["workflows"]
    return _validate(data if isinstance(data, list) else [data])


def load_rules():
    return json.loads(RULES_PATH.read_text(encoding="utf-8-sig"))


def analyze(workflow, target, rules):
    _validate([workflow])
    config = rules.get("targets", {}).get(target)
    if config is None:
        raise ValueError("unsupported target version: " + str(target))
    result = {"name": workflow.get("name") or "workflow", "target": target,
              "rules_version": rules.get("rules_version", "unknown"),
              "last_updated": rules.get("last_updated", "unknown")}
    for key in ("nodes", "risks", "removed", "behaviour_notes", "credentials", "suspicious", "unknown"):
        result[key] = []
    risky = set()
    for index, node in enumerate(workflow["nodes"]):
        name, kind, tv = node["name"], node["type"], node["typeVersion"]
        covered = any(compare_versions(tv, v) == 0 for v in config.get("known_versions", {}).get(kind, []))
        item = {"name": name, "type": kind, "typeVersion": tv,
                "community": not kind.startswith(("n8n-nodes-base.", "@n8n/")), "covered": covered}
        result["nodes"].append(item)
        if not covered:
            result["unknown"].append(item.copy())
            risky.add(index)
        threshold = config.get("removed_type_versions", {}).get(kind)
        if kind in config.get("removed_types", []) or (threshold is not None and compare_versions(tv, threshold) < 0):
            result["removed"].append(item.copy())
            risky.add(index)
        minimum = config.get("min_type_version", {}).get(kind)
        if minimum is not None and compare_versions(tv, minimum) < 0:
            result["risks"].append({"name": name, "type": kind, "typeVersion": tv, "recommended": minimum})
            risky.add(index)
            note = config.get("behaviour_notes", {}).get(kind)
            if note:
                result["behaviour_notes"].append({"name": name, "type": kind, "note": note})
        for credential_type, credential in _entries(node.get("credentials", {})):
            result["credentials"].append({"node": name, "credentialType": credential_type,
                                          "name": credential.get("name"), "id": credential.get("id")})
        for flag in FLAGS:
            if node.get(flag) is True or node.get("parameters", {}).get(flag) is True:
                result["suspicious"].append({"name": name, "type": kind, "setting": flag})
                risky.add(index)
    result["summary"] = {"nodes": len(result["nodes"]), "risky": len(risky),
                         "removed": len(result["removed"]), "credential_refs": len(result["credentials"])}
    result["status"] = "BLOCK" if result["removed"] else "REVIEW" if risky else "CLEAN"
    result["exit_code"] = int(result["status"] != "CLEAN")
    return result


def render(report, lang):
    zh = lang == "zh"
    lines = [f'{report["name"]} | target {report["target"]} | {report["status"]}', "Nodes:"]
    for item in report["nodes"]:
        category = "community" if item["community"] else "built-in"
        coverage = "covered" if item["covered"] else "UNKNOWN"
        lines.append("  {name} | {type} | {typeVersion} | ".format(**item) + category + " | " + coverage)
    sections = (("risks", "Version risks"), ("removed", "Removed nodes"),
                ("behaviour_notes", "Behaviour notes"), ("credentials", "Credential references"),
                ("suspicious", "Settings to review"), ("unknown", "Compatibility not confirmed"))
    templates = {"risks": "{name} ({type} {typeVersion} < recommended {recommended})",
                 "removed": "{name} ({type})", "behaviour_notes": "{name} ({type}): {note}",
                 "credentials": "{node}: {credentialType} name={name} id={id}",
                 "suspicious": "{name} ({type}): {setting}", "unknown": "{name} ({type}): UNKNOWN compatibility"}
    for key, title in sections:
        lines.append(title + ":")
        lines.extend(["  " + templates[key].format(**item) for item in report[key]] or ["  (none)"])
    if report["credentials"]:
        lines.append("Sharing note: remove credential names and IDs before sharing.")
    lines.append("Rule coverage does not confirm successful import or execution. Test the workflow in n8n.")
    lines.append("Rules {rules_version} · updated {last_updated}".format(**report))
    template = ("摘要：{nodes} 个节点，{risky} 个风险，{removed} 个已移除，{credential_refs} 个凭据引用；退出码 {code}"
                if zh else "{nodes} nodes, {risky} risky, {removed} removed, {credential_refs} credential refs (exit {code})")
    lines.append(template.format(**report["summary"], code=report["exit_code"]))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline n8n workflow version review")
    parser.add_argument("workflow", help="path to one n8n workflow export JSON (bundles are not accepted)")
    parser.add_argument("--target", required=True, help="target n8n version, e.g. 3.0.0")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--lang", choices=("en", "zh"), default="en")
    args = parser.parse_args(argv)
    try:
        with open(args.workflow, "rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Export is over 5 MB (5242880 UTF-8 bytes)")
        data = _decode(raw.decode("utf-8"))
        if isinstance(data, list) or (isinstance(data, dict) and "workflows" in data):
            raise ValueError("CLI accepts one workflow object, not a bundle; export a single workflow")
        report = analyze(data, args.target, load_rules())
        output = json.dumps(report, ensure_ascii=True, indent=2) if args.json else render(report, args.lang)
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
        print(output)
        return report["exit_code"]
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
