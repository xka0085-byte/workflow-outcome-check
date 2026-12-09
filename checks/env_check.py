#!/usr/bin/env python3
"""Check required environment keys in the process that runs a schedule."""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

try:
    from checks.common import build_parser, emit, main_error, parse_args, result
except ModuleNotFoundError:  # Support direct execution with Python 3.10+.
    from common import build_parser, emit, main_error, parse_args, result

WARNING = "This must be run inside the process that executes the schedule, after config loading."


def required_keys(path: str | Path) -> list[str]:
    keys = []
    seen = set()
    for line_number, raw in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        if "=" in text:
            key, _ignored_value = text.split("=", 1)
            key = key.strip()
        else:
            key = text
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ValueError(f"invalid environment key at line {line_number}")
        if key not in seen:
            keys.append(key)
            seen.add(key)
    return keys


def process_environment(pid: int | None, environ: dict[str, str]) -> tuple[dict[str, str] | None, dict]:
    if pid is not None and os.name == "nt":
        return None, {"source": f"pid:{pid}", "reason": "Reading a process environment by PID is unsupported on Windows"}
    if pid is None or pid == os.getpid():
        try:
            if os.name == "posix":
                name = Path(f"/proc/{os.getpid()}/comm").read_text(encoding="utf-8", errors="replace").strip()
            else:
                name = Path(sys.executable).name
        except OSError:
            name = Path(sys.executable).name
        return environ, {"source": "current_process", "pid": os.getpid(), "process_identity": name,
                         "config_loaded": "observed in current process at check time"}
    try:
        environ_path = Path(f"/proc/{pid}/environ")
        started = environ_path.stat().st_mtime
        raw = environ_path.read_bytes()
        finished = environ_path.stat().st_mtime
        values = {}
        for item in raw.split(b"\0"):
            if not item or b"=" not in item:
                continue
            key, value = item.split(b"=", 1)
            values[key.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
        process = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8", errors="replace").strip()
        return values, {"source": f"pid:{pid}", "pid": pid, "actual_process_name": process,
                        "environment_snapshot_unchanged": started == finished,
                        "config_loaded": "initial environment at process execution; later environment changes and config reloads are not established by /proc"}
    except (OSError, PermissionError) as exc:
        return None, {"source": f"pid:{pid}", "reason": f"Target process environment inaccessible ({type(exc).__name__})"}


def check(required: list[str], environ: dict[str, str] | None, source: dict) -> list[dict]:
    results = []
    for key in required:
        if environ is None:
            state = "unavailable"
            status = "UNKNOWN"
            length = None
        elif key not in environ:
            state = "missing"
            status = "FAIL"
            length = None
        elif environ[key] == "":
            state = "empty"
            status = "FAIL"
            length = 0
        else:
            state = "present"
            status = "PASS"
            length = len(environ[key])
        evidence = {"key": key, "state": state, "length": length, **source}
        results.append(result(f"environment:{key}", status, evidence))
    if not results:
        results.append(result("environment:required_keys", "UNKNOWN", {"reason": "No required keys were found", **source}))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = build_parser(__doc__)
    parser.add_argument("--required-file", required=True)
    parser.add_argument("--process-name")
    parser.add_argument("--pid", type=int)
    parser.add_argument("--json", action="store_true")
    args, error_code = parse_args(parser, argv)
    if error_code is not None:
        return error_code
    if args.pid is not None and args.pid <= 0:
        return main_error("--pid must be a positive integer", args.json)
    if args.process_name is not None and (not args.process_name.strip() or args.pid is None):
        return main_error("--process-name requires --pid and a non-empty exact process name", args.json)
    print(WARNING, file=sys.stderr)
    try:
        keys = required_keys(args.required_file)
    except UnicodeDecodeError as exc:
        return main_error(f"Invalid required-file encoding ({type(exc).__name__})", args.json)
    except OSError as exc:
        return main_error(f"Cannot read required-file ({type(exc).__name__})", args.json)
    except ValueError as exc:
        return main_error(str(exc), args.json)
    environ, source = process_environment(args.pid, dict(os.environ))
    checks = check(keys, environ, source)
    if args.pid is not None:
        if not args.process_name:
            checks.append(result("process_identity", "UNKNOWN", {"reason": "PID selected; --process-name is needed to verify the intended process"}))
        elif environ is None:
            checks.append(result("process_identity", "UNKNOWN", {"reason": "Target process name could not be verified"}))
        else:
            actual = source.get("actual_process_name", source.get("process_identity", ""))
            matches = bool(actual) and actual == args.process_name
            checks.append(result("process_identity", "PASS" if matches else "FAIL", {
                "expected_process_name": args.process_name,
                "actual_process_name": actual,
                "matches": matches,
            }))
        if environ is not None:
            checks.append(result("config_load_timing", "UNKNOWN", {
                "reason": "The process environment does not establish when application configuration was loaded"
            }))
    return emit(checks, args.json)


if __name__ == "__main__":
    sys.exit(main())
