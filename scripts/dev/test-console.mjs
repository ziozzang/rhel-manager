import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

function loadConsole() {
  const fields = new Map();
  const document = {
    querySelectorAll: () => [],
    addEventListener() {},
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, { addEventListener() {}, value: '' });
      return fields.get(id);
    }
  };
  const context = vm.createContext({ document, fetch: () => new Promise(() => {}) });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  return { context, fields };
}

test('agent names and action arguments remain text after a console refresh', () => {
  const { context, fields } = loadConsole();
  context.agent = { hostname: '<lab-node>', agent_id: 'node "A" & B', revoked: false };
  vm.runInContext('state.agents = [agent]; renderAgentsTable()', context);
  const html = fields.get('agentsBody').innerHTML;
  assert.ok(html.includes('&lt;lab-node&gt;'));
  assert.ok(!html.includes('<lab-node>'));
  assert.ok(html.includes('data-click="removeAgent"'));
  assert.ok(html.includes('node &quot;A&quot; &amp; B'));
  assert.doesNotMatch(html, /\son(?:click|change)\s*=/i);
});

test('every control in the shipped page has an action in the console', () => {
  const html = readFileSync(new URL('../../crates/rhel-server/web/index.html', import.meta.url), 'utf8');
  const { context } = loadConsole();
  const actions = vm.runInContext('consoleActions', context);
  for (const [, name] of html.matchAll(/data-(?:click|change|enter|input)="([^"]+)"/g)) {
    assert.equal(typeof actions.get(name), 'function', name);
  }
});

test('sorting and filtering repositories keep the full source list for the next refresh', () => {
  const { context, fields } = loadConsole();
  vm.runInContext(`
    state.repoSources = [{repo_id: 'rhel10'}, {repo_id: 'rhel8'}];
    listFilters.set('repoSourcesBody', { query: 'rhel', order: 'asc' });
    renderRepoList();
  `, context);
  const rows = fields.get('repoSourcesBody');
  assert.ok(rows.innerHTML.indexOf('<strong>rhel8') < rows.innerHTML.indexOf('<strong>rhel10'));
  vm.runInContext("listFilters.set('repoSourcesBody', { query: 'absent' }); renderRepoList()", context);
  assert.match(rows.innerHTML, /검색 조건/);
  vm.runInContext("listFilters.clear(); renderRepoList()", context);
  assert.ok(rows.innerHTML.indexOf('<strong>rhel10') < rows.innerHTML.indexOf('<strong>rhel8'));
});

test('shipped index.html has unique DOM ids and balanced section tags', () => {
  const html = readFileSync(new URL('../../crates/rhel-server/web/index.html', import.meta.url), 'utf8');
  const seen = new Set();
  for (const [, id] of html.matchAll(/\sid="([^"]+)"/g)) {
    assert.ok(!seen.has(id), `duplicate id: ${id}`);
    seen.add(id);
  }
  const opens = (html.match(/<section\b/g) || []).length;
  const closes = (html.match(/<\/section>/g) || []).length;
  assert.equal(opens, closes, `unbalanced <section> tags: ${opens} open vs ${closes} close`);
});

test('blast-radius view renders backend impacted packages array', async () => {
  const fields = new Map();
  const document = {
    querySelectorAll: () => [],
    addEventListener() {},
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, { addEventListener() {}, value: '' });
      return fields.get(id);
    }
  };
  const fetch = async (url) => {
    if (url.startsWith('/api/v1/secdb/blast-radius')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          total_impacted: 2,
          impacted: [{ name: 'curl', depth: 1 }, { name: 'nginx', depth: 2 }]
        })
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };
  const context = vm.createContext({ document, fetch });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  document.getElementById('secdbBlastPkg').value = 'openssl-libs';
  await vm.runInContext('queryRepoBlastRadius()', context);
  const html = fields.get('impactPanel').innerHTML;
  assert.ok(html.includes('curl (d=1)'));
  assert.ok(html.includes('nginx (d=2)'));
});
