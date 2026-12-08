# Acceptance checklist — simplified release candidate

Automated locally on 2026-12-08 with real browser tests plus CLI/JavaScript parity. Check the release report for exact runs and limitations.

- [x] 1. Selecting/dropping a JSON file automatically checks it. Paste auto-checks after a pause. Single workflow, array and `{ "workflows": [...] }` are supported; samples need one click.
- [x] 2. Empty object, empty nodes, invalid node members and malformed fields give actionable errors; no invalid workflow is labeled CLEAN.
- [x] 3. Fresh malformed JSON and actual binary bytes produce new errors; UTF-8 BOM works. Old reports and export controls clear as soon as input changes.
- [x] 4. Valid 4.9 MiB input works; 5.1 MiB is stopped before JSON.parse. 1,001 nodes and more than 50 workflows are limited; technical rows render in batches.
- [x] 5. A node name containing HTML or an event handler stays text; no image or dialog executes. Markdown also escapes link/image/HTML/table syntax.
- [x] 6. One root rules.json fetch per load; no interaction uploads. CSP blocks a synthetic external fetch. Invalid or missing rules offer a reload path; paste waits for slow rules.
- [x] 7. 375px layout has no page overflow, buttons are at least 44px high, technical tables scroll horizontally. Paste completion moves keyboard focus to the report.
- [x] 8. Copy succeeds when available and reports a real failure when both clipboard paths fail. Markdown downloads contain current results, including batch exports.
- [x] 9. Credential names/IDs are masked by default with unique numbering across workflows. Raw paste text clears after success. One global toggle controls report DOM and exports; it locks during clipboard writes.
- [x] 10. Node VM executes the real analyzer.js and compares full reports against Python for fixtures, real node types, integer boundaries, unknown coverage, flags, credentials, Unicode, errors and limits. Browser summaries agree too.

Additional checks: a delayed file read never replaces a newer result or restores cleared data; a newly configured target automatically becomes available and triggers recalculation; actual Agent 1.7 receives REVIEW, not a fabricated removal BLOCK.

Not yet verified: Safari, real n8n imports/execution, hosted GitHub Pages, low-end phones and unaided first-time users. A file check is not proof of successful workflow execution. No GitHub publish occurs until the owner explicitly approves it.
