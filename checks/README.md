# Three-layer checks

All scripts use Python 3.10+ and the standard library. Their JSON entries share exactly these keys: `check`, `status` (`PASS`, `FAIL`, `UNKNOWN`), `evidence`. JSON envelopes also expose an `exit_code`.

The tools perform bounded, opt-in checks. `.env.example` lists required key names, either bare (`WEBHOOK_SECRET`) or as assignments (`WEBHOOK_SECRET=`); assignment values are ignored. `env_check.py` never reads another process on Windows; on Linux `/proc/PID/environ` can be permission-restricted or cannot prove later config reloads. It reports key presence/state/length only. It always emits the required warning. Without `--pid`, key checks apply to this CLI process and its process identity is recorded; that mode cannot independently inspect an already-running scheduler. To check a named scheduler, provide `--pid` and `--process-name`; identity is compared exactly. Linux `/proc/PID/environ` normally describes the initial environment at process execution, not later changes. PID mode adds `config_load_timing: UNKNOWN` even when all keys and the exact process name match. The warning instructs operators to run the check in the scheduler process after configuration loading. On Windows PID mode is UNKNOWN.

`endpoint_ping.py` sends only the explicit POST target. Use a controlled endpoint and a secret supplied via the named environment variable. It sends a SHA-256 HMAC header and reports response status/hash/time, never secret or signature. Redirects are not followed. Body is limited to 1 MiB; response hashing is capped at 1 MiB. Repeat is limited to 20 requests and prints a hint to compare downstream record counts; it does not infer exactly-once delivery.

`report.py` writes three fixed sections in order: Artifact, Runtime, External. UNKNOWN is never treated as PASS. It validates artifact summary/list consistency, and treats a CLEAN report that still contains findings as UNKNOWN. Unsupported node types and credential-sharing notes remain unresolved. PASS means only that the listed checks passed, not that a workflow will execute correctly. Provide each upstream JSON report explicitly. An optional upstream `exit_code` is cross-checked against its entries; conflicts and input errors stay UNKNOWN. Input reports are limited to 10 MiB each. JSON and Markdown share masking for known secret fields and Bearer/token-style text. Review arbitrary node names and free-text evidence before sharing; heuristic masking is not a guarantee that arbitrary prose is secret-free.

## Loopback example (PowerShell)

Start the test fixture in a separate terminal and leave it running:

```powershell
python tests/http_test_server.py --port 8765
```

Then, from the repository root (the key below is a public fixture value):

```powershell
$env:CHECK_FIXTURE_SECRET = 'local-test-key'
python diff.py fixtures/clean.json --target 3.0.0 --json | Out-File -Encoding utf8 artifact.json
python checks/env_check.py --required-file fixtures/.env.example --json | Out-File -Encoding utf8 runtime.json
python checks/endpoint_ping.py --url http://127.0.0.1:8765/hmac --secret-env CHECK_FIXTURE_SECRET --body fixtures/ping.json --repeat 2 --json | Out-File -Encoding utf8 external.json
python checks/report.py --artifact artifact.json --runtime runtime.json --external external.json --out report.md --json
```

This example deliberately checks the terminal's actual environment. Missing required keys produce FAIL; setting them in this terminal would not prove that an already-running scheduler loaded them. `fixtures/checks/endpoint.example.json` documents the endpoint arguments; it is a reference file, not a configuration-file input option.

Exit 1 means at least one FAIL, even if other checks are UNKNOWN. Exit 2 means UNKNOWN without FAIL. Exit 3 means an input or invocation error. Avoid chaining these commands with `&&` when you still want a report for FAIL/UNKNOWN results. `diff.py` keeps its existing artifact-specific exit codes; `report.py` maps its structured findings into the shared three-state schema.

An endpoint PASS means only a complete, nonempty 2xx response (and matching response hashes across requested repeats). A single request has no repeatability evidence. HTML or an application-level error inside HTTP 200 may still satisfy this transport check; downstream business success and exactly-once processing are not evaluated.
