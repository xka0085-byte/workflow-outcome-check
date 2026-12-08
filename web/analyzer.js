/* Pure offline analysis shared by the UI and Node VM parity tests. */
(() => {
  'use strict';
  const MAX_BYTES = 5 * 1024 * 1024, MAX_NODES = 1000, MAX_WORKFLOWS = 50;
  const FLAGS = ['continueOnFail', 'retryOnFail', 'alwaysOutputData'];
  const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
  const get = (value, key, fallback) => own(value, key) ? value[key] : fallback;
  const fail = message => { throw new Error(message); };

  function versionParts(value) {
    if (typeof value === 'number') {
      if (!Number.isFinite(value) || value <= 0) fail('typeVersion must be a positive number or dotted version string');
      value = String(value);
      if (value.includes('e')) {
        const [coefficient, exponentText] = value.split('e');
        const [whole, fraction = ''] = coefficient.split('.');
        const digits = whole + fraction, point = whole.length + Number(exponentText);
        value = point <= 0 ? '0.' + '0'.repeat(-point) + digits :
          point >= digits.length ? digits + '0'.repeat(point - digits.length) : digits.slice(0, point) + '.' + digits.slice(point);
      }
    }
    if (typeof value !== 'string' || !/^[0-9]+(?:\.[0-9]+)*$/.test(value)) {
      fail('typeVersion must be a positive number or dotted version string');
    }
    const parts = value.split('.').map(part => part.replace(/^0+/, '') || '0');
    while (parts.length && parts[parts.length - 1] === '0') parts.pop();
    if (!parts.length) fail('typeVersion must be a positive number or dotted version string');
    return parts;
  }

  function compareVersions(left, right) {
    const a = versionParts(left), b = versionParts(right);
    for (let index = 0; index < Math.max(a.length, b.length); index++) {
      const x = a[index] || '0', y = b[index] || '0';
      if (x.length !== y.length) return x.length > y.length ? 1 : -1;
      if (x !== y) return x > y ? 1 : -1;
    }
    return 0;
  }

  function validate(workflows) {
    if (!workflows.length) fail('Export has no workflows to check');
    if (workflows.length > MAX_WORKFLOWS) fail('Export exceeds the limit of 50 workflows');
    let total = 0;
    workflows.forEach((workflow, wi) => {
      const where = `Workflow ${wi + 1}`;
      if (!object(workflow) || !Array.isArray(workflow.nodes)) fail(`${where}: not an n8n workflow export: 'nodes' must be a list`);
      if (own(workflow, 'name') && typeof workflow.name !== 'string') fail(`${where}: name must be a string`);
      if (!workflow.nodes.length) fail(`${where}: no nodes to check`);
      total += workflow.nodes.length;
      if (total > MAX_NODES) fail('Export exceeds the limit of 1000 total nodes');
      for (const [ni, node] of workflow.nodes.entries()) {
        const loc = `${where}, node ${ni + 1}`;
        if (!object(node)) fail(`${loc}: node must be an object`);
        for (const field of ['name', 'type']) {
          if (typeof node[field] !== 'string' || !node[field].trim()) fail(`${loc}: ${field} must be a non-empty string`);
        }
        try { versionParts(node.typeVersion); } catch (error) { fail(`${loc}: ${error.message}`); }
        for (const field of ['parameters', 'credentials']) {
          if (own(node, field) && !object(node[field])) fail(`${loc}: ${field} must be an object`);
        }
        for (const [credentialType, credential] of Object.entries(node.credentials || {})) {
          if (!object(credential)) fail(`${loc}: credential ${credentialType} must be an object`);
          for (const field of ['name', 'id']) {
            if (own(credential, field) && !(typeof credential[field] === 'string' ||
                (typeof credential[field] === 'number' && Number.isFinite(credential[field])))) {
              fail(`${loc}: credential ${credentialType}.${field} must be a string or number`);
            }
          }
        }
        for (const settings of [node, node.parameters || {}]) {
          for (const flag of FLAGS) {
            if (own(settings, flag) && typeof settings[flag] !== 'boolean') fail(`${loc}: ${flag} must be a boolean`);
          }
        }
      }
    });
    return workflows;
  }

  function parse(text) {
    if (typeof text !== 'string') fail('Workflow input must be text');
    // Count UTF-8 bytes without DOM, TextEncoder, or an allocation proportional to input.
    let bytes = 0;
    for (let index = 0; index < text.length; index++) {
      const point = text.codePointAt(index);
      bytes += point <= 0x7f ? 1 : point <= 0x7ff ? 2 : point <= 0xffff ? 3 : 4;
      if (point > 0xffff) index++;
      if (bytes > MAX_BYTES) fail('Export is over 5 MB (5242880 UTF-8 bytes)');
    }
    let data;
    try { data = JSON.parse(text.replace(/^\uFEFF+/, '')); }
    catch (_) { fail('not an n8n workflow export: invalid JSON'); }
    if (object(data) && own(data, 'workflows')) {
      if (!Array.isArray(data.workflows)) fail("'workflows' must be a list");
      data = data.workflows;
    }
    return validate(Array.isArray(data) ? data : [data]);
  }

  function analyze(workflow, target, rules) {
    validate([workflow]);
    const config = get(rules.targets || {}, target, null);
    if (config === null) fail('unsupported target version: ' + String(target));
    const out = {
      name: workflow.name || 'workflow', target,
      rules_version: get(rules, 'rules_version', 'unknown'), last_updated: get(rules, 'last_updated', 'unknown'),
      nodes: [], risks: [], removed: [], behaviour_notes: [], credentials: [], suspicious: [], unknown: []
    };
    const risky = new Set();
    workflow.nodes.forEach((node, index) => {
      const {name, type, typeVersion} = node;
      const covered = get(config.known_versions || {}, type, []).some(version => compareVersions(typeVersion, version) === 0);
      const item = {name, type, typeVersion, community: !(type.startsWith('n8n-nodes-base.') || type.startsWith('@n8n/')), covered};
      out.nodes.push(item);
      if (!covered) { out.unknown.push({...item}); risky.add(index); }
      const threshold = get(config.removed_type_versions || {}, type, null);
      if ((config.removed_types || []).includes(type) || (threshold !== null && compareVersions(typeVersion, threshold) < 0)) {
        out.removed.push({...item}); risky.add(index);
      }
      const minimum = get(config.min_type_version || {}, type, null);
      if (minimum !== null && compareVersions(typeVersion, minimum) < 0) {
        out.risks.push({name, type, typeVersion, recommended: minimum}); risky.add(index);
        const note = get(config.behaviour_notes || {}, type, null);
        if (note) out.behaviour_notes.push({name, type, note});
      }
      Object.entries(node.credentials || {}).forEach(([credentialType, credential]) => {
        out.credentials.push({node: name, credentialType, name: get(credential, 'name', null), id: get(credential, 'id', null)});
      });
      FLAGS.forEach(setting => {
        if (node[setting] === true || (node.parameters || {})[setting] === true) {
          out.suspicious.push({name, type, setting}); risky.add(index);
        }
      });
    });
    out.summary = {nodes: out.nodes.length, risky: risky.size, removed: out.removed.length, credential_refs: out.credentials.length};
    out.status = out.removed.length ? 'BLOCK' : risky.size ? 'REVIEW' : 'CLEAN';
    out.exit_code = out.status === 'CLEAN' ? 0 : 1;
    return out;
  }

  globalThis.WorkflowCheck = Object.freeze({parse, analyze, compareVersions, MAX_BYTES, MAX_NODES, MAX_WORKFLOWS});
})();
