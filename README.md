# Workflow Check
A local review of an n8n workflow before upgrading. Choose a file, read the next steps, share the report. The web page and CLI inspect the exported workflow; optional runtime and endpoint scripts check other layers separately.

## Web version

1. Open the hosted website. No installation or account is needed.
2. Choose the `.json` file downloaded from your workflow's **⋯ → Download** menu in n8n. It checks automatically. A sample is available if you have no file yet.
3. Read **What to do next**, then **Copy report** or **Download report**. Credential names and IDs are hidden by default; workflow and node names remain in the report.

You can also drop a file or paste an export. Single workflows, arrays and `{ "workflows": [...] }` bundles are supported. Changing the input clears the previous report immediately. The paste box clears after success. **Start over** clears the loaded data.

Checks currently cover listed versions of AI Agent, Gmail Trigger and Manual Trigger in n8n 3.0.0. Other types/versions are marked for review. This is not an execution test: no green result guarantees an email, row or record will arrive. Target-version source references are in `rules.json`; previous unsupported removal claims were corrected.

Everything is processed in this browser. No uploads, accounts, analytics or third-party scripts. Only the shared root `rules.json` is fetched as application data. Report downloads are Markdown text; review node/workflow names before sharing. Limit: 5 MiB, 50 workflows and 1,000 total nodes.

## Local preview and hosting

On Windows with Python installed, double-click `Open-Workflow-Check.cmd`. Or run `python tools/workflow_preview.py`. This optional static preview opens your browser and serves only product assets on `127.0.0.1`; it has no upload endpoint. Double-clicking the HTML alone does not load the rule file.

For GitHub Pages, deploy the independent product repository's `main` branch from `/(root)`. The packaged root page leads to `web/`; root `rules.json` must be deployed too. Publishing is a separate operator action.

## CLI and tests

```sh
python diff.py fixtures/clean.json --target 3.0.0
python diff.py workflow.json --target 3.0.0 --json
python -m unittest discover -s tests -p 'test*.py' -v
```

CLI: Python 3.10+, standard library only; single workflow input. Exit 0 = no review items in covered checks, 1 = review/block, 2 = invalid input. Credential references are reported separately from compatibility. Optional `--lang zh`. Tests use Node for cross-language parity and optional Playwright + Chrome/Chromium for browsers (`CHECK_BROWSER` selects a binary); no npm or build step. See `web/CHECKLIST.md` for acceptance coverage. MIT license.

## Three-layer checks

The artifact checker (`diff.py`) reads an export only. Runtime environment checks (`checks/env_check.py`) compare required key names from `.env.example` with the current process, or `/proc/PID/environ` on Linux. Key values are never printed. A separate CLI process cannot establish what an already-running scheduler loaded; PID mode requires `--process-name`, and config-load timing remains UNKNOWN because `/proc` provides no reliable load timestamp. With `--pid`, also pass the exact `--process-name` to verify the intended scheduler. Linux `/proc/PID/environ` normally reflects the environment at process execution, not subsequent application config reloads; Windows PID mode is UNKNOWN. The required warning is printed to stderr so the user remembers to run it in the scheduler process after configuration loads.

The external check (`checks/endpoint_ping.py`) sends a bounded, HMAC-SHA256 signed POST only to the explicitly supplied `--url`. It never follows redirects. Missing secret is UNKNOWN; HTTP non-2xx is FAIL; transport silence/timeout/empty 2xx and unstable repeated replies are UNKNOWN. Repeats (1–20) are probes, not proof of exactly-once processing; compare downstream event counts yourself. Secrets and signatures are not printed; endpoints are redacted from reports.

```sh
python checks/env_check.py --required-file fixtures/.env.example --json > runtime.json
python checks/endpoint_ping.py --url https://YOUR-HOST/webhook/ID --secret-env WEBHOOK_SECRET --body fixtures/ping.json --repeat 2 --json > external.json
python diff.py fixtures/clean.json --target 3.0.0 --json > artifact.json
python checks/report.py --artifact artifact.json --runtime runtime.json --external external.json --out report.md --json
```

All check entries use `check`, `status` (`PASS`/`FAIL`/`UNKNOWN`), and `evidence`. Exit codes: 0 all PASS, 1 at least one FAIL, 2 UNKNOWN with no FAIL, 3 bad arguments/configuration. Report validation also marks internally inconsistent artifact summaries UNKNOWN. See `checks/README.md`. HTTP integration tests bind to loopback only.

I audit workflows for silent failures — free while in research.
