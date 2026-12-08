/* UI only. Analysis lives in analyzer.js; the only data fetch is ../rules.json. */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const core = globalThis.WorkflowCheck;
  const input = $('workflow-input');
  let rules, loadState = 'loading', loaded = null, reports = [], revision = 0, timer;
  const localNotice = 'Generated locally in your browser. Nothing was uploaded.';
  const samples = {
    'clean.json': ['Clean Sample', 'Manual Trigger', 'n8n-nodes-base.manualTrigger', 1],
    'ai_agent_1_7.json': ['AI Agent Version Sample', 'AI Agent', '@n8n/n8n-nodes-langchain.agent', 1.7],
    'gmail_trigger_1_2.json': ['Gmail Trigger Version Sample', 'Gmail Trigger', 'n8n-nodes-base.gmailTrigger', 1.2]
  };
  const titles = {CLEAN: 'No issues found in these checks', REVIEW: 'Review before upgrading', BLOCK: 'Replace a removed node first'};
  const el = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  };
  function add(parent, tag, text, cls) { const node = el(tag, text, cls); parent.append(node); return node; }
  function invalidate(message = '') {
    revision++; clearTimeout(timer); loaded = null; reports = [];
    $('batch-results').replaceChildren(); $('results').hidden = true;
    $('copy-md').disabled = $('download-md').disabled = true; $('mask-credentials').disabled = false;
    $('error').hidden = true; $('error').textContent = ''; $('share-status').textContent = '';
    $('input-status').textContent = message;
    $('results').removeAttribute('aria-busy');
    return revision;
  }
  function fail(message, ticket) {
    if (ticket !== revision) return;
    const friendly = /invalid JSON|not an n8n/.test(message) ? 'This does not look like a complete workflow export. Download the .json file from n8n and try again.' :
      /no nodes|no workflows/.test(message) ? 'This export has no workflow steps to check. Choose a workflow that contains at least one step.' :
      /must be|typeVersion/.test(message) ? 'A step in this export is incomplete or has an unexpected format. Download a fresh copy from n8n, or share the details below with the workflow owner.' :
      /1000|50 workflows/.test(message) ? 'This export contains too many workflows or steps for a quick check. Export a smaller group and try again.' : message;
    $('error').replaceChildren(el('p', friendly));
    if (friendly !== message) {
      const detail = add($('error'), 'details'); add(detail, 'summary', 'Details for the workflow owner'); add(detail, 'p', message);
    }
    $('error').hidden = false;
    $('input-status').textContent = 'Choose another export or try a sample.';
  }
  function setBusy(message) { $('input-status').textContent = message; }
  function finish(workflows, ticket, label, focus) {
    if (ticket !== revision) return;
    try {
      if (!rules) throw new Error('Checks are still loading. Please try again in a moment.');
      const next = workflows.map(workflow => core.analyze(workflow, $('target').value, rules));
      if (ticket !== revision) return;
      const focusWasInPaste = $('paste-panel').contains(document.activeElement);
      loaded = workflows; reports = next; input.value = ''; $('file-input').value = '';
      $('paste-panel').open = false; $('error').hidden = true;
      $('input-status').textContent = `${label} · ${reports.length} workflow${reports.length === 1 ? '' : 's'} checked.`;
      renderReports(); $('results').hidden = false;
      $('copy-md').disabled = $('download-md').disabled = false;
      if (focus || focusWasInPaste) $('results-title').focus({preventScroll: false});
    } catch (err) { fail(err.message, ticket); }
  }
  function checkText(text, ticket, label, focus = false) {
    if (!rules) {
      setBusy(loadState === 'loading' ? 'Loading checks… Your pasted text will be checked when ready.' : 'Checks are unavailable. Use Reload checks to try again.');
      return;
    }
    setBusy('Checking on your device…');
    setTimeout(() => {
      if (ticket !== revision) return;
      try { finish(core.parse(text), ticket, label, focus); }
      catch (err) { fail(err.message, ticket); }
    }, 0);
  }
  function checkPasted(focus = false) {
    const text = input.value, ticket = invalidate();
    checkText(text, ticket, 'Pasted workflow', focus);
  }
  async function loadFile(file) {
    if (!file) return;
    const ticket = invalidate(); input.value = '';
    if (file.size > core.MAX_BYTES) return fail('This file is over 5 MB. Export one smaller workflow and choose it here.', ticket);
    if (!file.name.toLowerCase().endsWith('.json')) return fail('Choose the .json file downloaded from n8n. See “Where do I find my workflow file?” below.', ticket);
    setBusy('Reading your file locally…');
    try {
      const bytes = await file.arrayBuffer();
      if (ticket !== revision) return;
      let text;
      try { text = new TextDecoder('utf-8', {fatal: true}).decode(bytes); }
      catch (_) { throw new Error('This is not a readable text export. Download a fresh .json file from n8n and try again.'); }
      checkText(text, ticket, file.name, true);
    } catch (err) { fail(err.message, ticket); }
  }
  function nextSteps(r) {
    const steps = [];
    r.removed.forEach(n => steps.push([n.name, 'Ask the workflow owner to replace this removed node, then export and check again.']));
    r.behaviour_notes.forEach(n => steps.push([n.name, n.note]));
    r.risks.filter(n => !r.behaviour_notes.some(b => b.name === n.name && b.type === n.type)).forEach(n =>
      steps.push([n.name, `Ask the workflow owner to review this older node version (${n.typeVersion}); the target recommends ${n.recommended}. Test a copy before changing it.`]));
    r.unknown.forEach(n => steps.push([n.name, 'This node or version is outside our verified checks. Ask the workflow owner or node provider to confirm it works on the target version.']));
    const settings = {
      continueOnFail: 'Errors may let the workflow continue. Ask the owner how a failed step is detected.',
      retryOnFail: 'This step retries after a failure. Ask the owner to check for duplicate emails, payments or records.',
      alwaysOutputData: 'This step can pass an empty result onwards. Ask the owner to check that the expected output really arrives.'
    };
    r.suspicious.forEach(n => steps.push([n.name, settings[n.setting]]));
    if (!steps.length) steps.push(['Next step', 'Test a copy in the target n8n version and confirm the expected email, row or record arrives. A file check does not run the workflow.']);
    return steps;
  }
  function chunked(parent, rows, render, size = 12) {
    let offset = 0;
    const container = add(parent, 'div');
    const more = add(parent, 'button', 'Show more', 'quiet'); more.type = 'button';
    const draw = () => {
      rows.slice(offset, offset + size).forEach(row => render(container, row)); offset += size;
      more.hidden = offset >= rows.length;
      more.textContent = `Show ${Math.min(size, rows.length - offset)} more (${rows.length} total)`;
    };
    more.addEventListener('click', draw); draw();
  }
  function renderReports() {
    $('batch-results').replaceChildren();
    let credentialOffset = 0;
    reports.forEach((r, index) => {
      const card = add($('batch-results'), 'article', undefined, 'report-card');
      add(card, 'p', localNotice, 'report-local');
      const head = add(card, 'div', undefined, 'report-title');
      add(head, 'h3', r.name); add(head, 'span', `${r.status} · ${titles[r.status]}`, `badge ${r.status.toLowerCase()}`);
      add(card, 'p', `Checked for n8n ${r.target}. ${r.summary.nodes} step${r.summary.nodes === 1 ? '' : 's'} reviewed.`, 'checked-for');
      const actionSection = add(card, 'section', undefined, 'next-steps');
      add(actionSection, 'h4', 'What to do next');
      chunked(actionSection, nextSteps(r), (parent, [name, message]) => {
        const item = add(parent, 'div', undefined, 'action-item'); add(item, 'strong', name); add(item, 'p', message);
      });
      if (r.credentials.length) add(card, 'p', `${r.credentials.length} saved connection reference${r.credentials.length === 1 ? '' : 's'} found. Names and IDs ${$('mask-credentials').checked ? 'are hidden' : 'are visible'} in this report. This tool does not connect to those accounts.`, 'credential-warning');
      const details = add(card, 'details', undefined, 'technical');
      add(details, 'summary', 'Technical details for your workflow owner');
      add(details, 'p', `${r.summary.nodes} nodes · ${r.summary.risky} risky · ${r.summary.removed} removed · ${r.summary.credential_refs} credential refs`, 'technical-summary');
      add(details, 'p', 'Risk counts include older versions, removed nodes, unknown compatibility and settings to review. Each node is counted once.', 'small');
      let built = false;
      const offset = credentialOffset;
      details.addEventListener('toggle', () => {
        if (!details.open || built) return;
        built = true; renderTechnical(details, r, offset, index);
      });
      credentialOffset += r.credentials.length;
      add(card, 'p', `Rules ${r.rules_version} · updated ${r.last_updated}`, 'report-version');
    });
  }
  function renderTechnical(parent, r, offset, index) {
    const wrap = add(parent, 'div', undefined, 'node-table-wrap');
    wrap.tabIndex = 0; wrap.setAttribute('role', 'region'); wrap.setAttribute('aria-label', `Nodes in workflow ${index + 1}`);
    const table = add(wrap, 'table'); add(table, 'caption', 'Node inventory and rule coverage');
    const header = add(add(table, 'thead'), 'tr');
    ['Name', 'Type', 'Version', 'Rule coverage'].forEach(label => { const th = add(header, 'th', label); th.scope = 'col'; });
    const body = add(table, 'tbody'); let count = 0;
    const more = add(parent, 'button', 'Show more nodes', 'quiet'); more.type = 'button';
    const draw = () => {
      r.nodes.slice(count, count + 50).forEach(n => {
        const row = add(body, 'tr');
        [n.name, n.type, n.typeVersion, n.covered ? 'Listed in checks' : 'UNKNOWN — ask owner'].forEach(v => add(row, 'td', v));
      });
      count += 50; more.hidden = count >= r.nodes.length;
    };
    more.addEventListener('click', draw); draw();
    if (r.credentials.length) {
      add(parent, 'h4', 'Saved connection references');
      chunked(parent, r.credentials.map((c, i) => ({...c, number: offset + i + 1})), (box, c) => {
        const name = $('mask-credentials').checked ? `credential_${c.number}` : String(c.name ?? '(unnamed)');
        const id = $('mask-credentials').checked ? 'hidden' : String(c.id ?? '(none)');
        add(box, 'p', `${c.node} · ${c.credentialType} · name: ${name} · id: ${id}`, 'credential-row');
      });
    }
  }
  // Escape all ASCII punctuation that can create Markdown links, images, HTML or tables.
  const md = value => String(value ?? '').replace(/[\r\n\t]+/g, ' ').replace(/[!"#$%&'()*+,\-./:;<=>?@[\\\]^_`{|}~]/g, '\\$&');
  function markdown() {
    let credentialOffset = 0;
    return reports.map(r => {
      const s = r.summary;
      const lines = [`# Workflow check: ${md(r.name)}`, '', localNotice, '', `**${r.status}: ${titles[r.status]}**`,
        `Target: n8n ${r.target}`, '', `${s.nodes} nodes · ${s.risky} risky · ${s.removed} removed · ${s.credential_refs} credential refs`, '',
        'Limited file review; no workflow was executed. Unlisted nodes or versions need review.', '', '## What to do next', ''];
      nextSteps(r).forEach(([name, message]) => lines.push(`- ${md(name)}: ${md(message)}`));
      lines.push('', '## Saved connection references', '');
      if (!r.credentials.length) lines.push('None.');
      r.credentials.forEach(c => {
        credentialOffset++;
        const name = $('mask-credentials').checked ? `credential_${credentialOffset}` : c.name;
        const id = $('mask-credentials').checked ? 'hidden' : c.id;
        lines.push(`- ${md(c.node)}: ${md(c.credentialType)} — name: ${md(name)}; id: ${md(id)}`);
      });
      lines.push('', '## Nodes', '', '| Name | Type | Version | Rule coverage |', '| --- | --- | --- | --- |');
      r.nodes.forEach(n => lines.push(`| ${md(n.name)} | ${md(n.type)} | ${md(n.typeVersion)} | ${n.covered ? 'Listed in checks' : 'UNKNOWN'} |`));
      lines.push('', `Rules ${r.rules_version} · updated ${r.last_updated}`, '');
      return lines.join('\n');
    }).join('\n---\n\n');
  }
  async function copyReport() {
    if (!reports.length) return;
    const ticket = revision, text = markdown(); let copied = false;
    // Keep the displayed sharing choice stable until clipboard work settles.
    $('mask-credentials').disabled = true; $('copy-md').disabled = true;
    try { await navigator.clipboard.writeText(text); copied = true; }
    catch (_) {
      if (ticket !== revision) return;
      const helper = el('textarea'); helper.value = text; helper.className = 'copy-helper'; helper.readOnly = true;
      document.body.append(helper); helper.select();
      try { copied = document.execCommand('copy') === true; } catch (_) { copied = false; }
      helper.remove();
    }
    if (ticket !== revision) return;
    $('mask-credentials').disabled = false; $('copy-md').disabled = false; $('copy-md').focus();
    $('share-status').textContent = copied ? 'Report copied. You can paste it into a message or ticket.' : 'Copy did not work in this browser. Use Download report instead.';
  }
  function downloadReport() {
    if (!reports.length) return;
    const slug = reports.length > 1 ? 'bundle' : (reports[0].name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 80) || 'workflow');
    const url = URL.createObjectURL(new Blob([markdown()], {type: 'text/markdown;charset=utf-8'}));
    const link = el('a'); link.href = url; link.download = `outcome-check-${slug}.md`;
    document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    $('share-status').textContent = 'Report download requested. Open the .md file as text or attach it to a message.';
  }
  $('choose-file').addEventListener('click', () => $('file-input').click());
  $('file-input').addEventListener('change', event => loadFile(event.target.files[0]));
  input.addEventListener('input', () => {
    const ticket = invalidate('Text changed. The previous report has been cleared.');
    if (input.value.trim()) timer = setTimeout(() => checkText(input.value, ticket, 'Pasted workflow'), 700);
  });
  $('analyze').addEventListener('click', () => checkPasted(true));
  $('target').addEventListener('change', () => {
    $('target-label').textContent = `n8n ${$('target').value}`;
    const previous = loaded, text = input.value, ticket = invalidate('Checking the selected target version…');
    if (previous) finish(previous, ticket, 'Loaded workflow', false);
    else if (text.trim()) checkText(text, ticket, 'Pasted workflow');
    else $('input-status').textContent = 'Choose a file to check this target version.';
  });
  $('clear').addEventListener('click', () => {
    invalidate(loadState === 'ready' ? 'Cleared. Choose a workflow or try a sample.' : 'Cleared. Waiting for checks to load.'); input.value = ''; $('file-input').value = '';
    $('mask-credentials').checked = true; $('paste-panel').open = false;
    if (loadState === 'failed') { fail('Checks are unavailable. Use Reload checks to try again.', revision); $('input-status').textContent = 'Checks are unavailable.'; }
    (loadState === 'ready' ? $('choose-file') : $('reload')).focus();
  });
  $('mask-credentials').addEventListener('change', () => { if (reports.length) renderReports(); $('share-status').textContent = ''; });
  $('copy-md').addEventListener('click', copyReport); $('download-md').addEventListener('click', downloadReport);
  document.querySelectorAll('[data-sample]').forEach(button => button.addEventListener('click', () => {
    const [name, nodeName, type, typeVersion] = samples[button.dataset.sample];
    const text = JSON.stringify({name, nodes: [{name: nodeName, type, typeVersion, parameters: {}, position: [240, 300]}], connections: {}});
    input.value = ''; checkText(text, invalidate(), 'Sample', true);
  }));
  const drop = $('dropzone');
  ['dragenter', 'dragover'].forEach(type => drop.addEventListener(type, event => { event.preventDefault(); drop.classList.add('dragover'); }));
  ['dragleave', 'drop'].forEach(type => drop.addEventListener(type, event => { event.preventDefault(); drop.classList.remove('dragover'); }));
  drop.addEventListener('drop', event => {
    if (!rules) return;
    if (event.dataTransfer.files.length !== 1) return fail('Choose one export file at a time. A single file can contain several workflows.', invalidate());
    loadFile(event.dataTransfer.files[0]);
  });
  document.addEventListener('dragover', event => { if (event.dataTransfer.types.includes('Files')) event.preventDefault(); });
  document.addEventListener('drop', event => { if (event.dataTransfer.types.includes('Files')) event.preventDefault(); });
  $('reload').addEventListener('click', () => location.reload());
  function validateRules(data) {
    const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
    if (!core || !object(data) || !object(data.targets) || !Object.keys(data.targets).length || typeof data.rules_version !== 'string' || typeof data.last_updated !== 'string') throw new Error('Rules invalid');
    Object.values(data.targets).forEach(config => {
      if (!object(config) || !object(config.known_versions)) throw new Error('Rules invalid');
      Object.values(config.known_versions).forEach(versions => {
        if (!Array.isArray(versions)) throw new Error('Rules invalid');
        versions.forEach(v => core.compareVersions(v, v));
      });
      ['removed_type_versions', 'min_type_version', 'behaviour_notes'].forEach(key => {
        if (config[key] !== undefined && !object(config[key])) throw new Error('Rules invalid');
      });
      Object.values(config.removed_type_versions || {}).concat(Object.values(config.min_type_version || {})).forEach(v => core.compareVersions(v, v));
      if (config.removed_types !== undefined && (!Array.isArray(config.removed_types) || config.removed_types.some(v => typeof v !== 'string'))) throw new Error('Rules invalid');
      if (Object.values(config.behaviour_notes || {}).some(v => typeof v !== 'string')) throw new Error('Rules invalid');
    });
  }
  fetch('../rules.json', {credentials: 'omit'}).then(response => {
    if (!response.ok) throw new Error('Rules missing'); return response.json();
  }).then(data => {
    validateRules(data);
    rules = data; loadState = 'ready'; const select = $('target'); select.replaceChildren();
    const versions = [...new Set(['3.0.0', ...Object.keys(rules.targets), '3.4.x'])];
    versions.forEach(v => { const option = el('option', rules.targets[v] ? v : `${v} — no verified checks yet`); option.value = v; option.disabled = !rules.targets[v]; select.append(option); });
    select.value = rules.targets['3.0.0'] ? '3.0.0' : Object.keys(rules.targets)[0];
    $('target-label').textContent = `n8n ${select.value}`;
    document.querySelectorAll('[data-sample], #choose-file, #analyze, #target').forEach(node => { node.disabled = false; });
    $('error').hidden = true; $('reload').hidden = true;
    $('input-status').textContent = 'Ready. Choose a file or try a sample — no setup needed.';
    if (input.value.trim()) { const text = input.value; checkText(text, invalidate(), 'Pasted workflow'); }
  }).catch(() => {
    loadState = 'failed'; rules = null;
    fail('Checks did not load. Reload this page. If the address starts with file://, open the hosted website or ask the owner to start the local preview from the product folder.', revision);
    $('reload').hidden = false;
  });
})();
