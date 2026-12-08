# Workflow Check
A private, local review of an n8n workflow before upgrading. Choose a file, read the next steps, share the report.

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
